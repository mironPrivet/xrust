use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use rustls::ServerConfig;
use tokio::sync::watch;

type ConfigBuilder = Arc<dyn Fn() -> Result<Arc<ServerConfig>> + Send + Sync>;

struct FileReloader {
    cert_path: PathBuf,
    key_path: PathBuf,
    builder: ConfigBuilder,
    last_mtimes: Mutex<(Option<SystemTime>, Option<SystemTime>)>,
}

/// Shared, hot-reloadable TLS server configuration holder.
///
/// Existing TLS connections keep using the `Arc<ServerConfig>` they started with,
/// while new handshakes call [`ReloadableTlsAcceptor::current`] to immediately pick
/// up rotated certificates.
pub struct ReloadableTlsAcceptor {
    current: RwLock<Arc<ServerConfig>>,
    reloader: Option<FileReloader>,
}

impl ReloadableTlsAcceptor {
    /// Wraps a fixed `ServerConfig` (e.g. inline PEM or `oneTimeLoading: true`).
    pub fn static_config(config: Arc<ServerConfig>) -> Self {
        Self {
            current: RwLock::new(config),
            reloader: None,
        }
    }

    /// Creates a reloadable holder backed by `cert_path` and `key_path` on disk.
    pub fn from_files<F>(cert_path: PathBuf, key_path: PathBuf, builder: F) -> Result<Self>
    where
        F: Fn() -> Result<Arc<ServerConfig>> + Send + Sync + 'static,
    {
        let initial_mtimes = (file_mtime(&cert_path), file_mtime(&key_path));
        let initial_config = builder().context("load initial TLS certificate")?;
        Ok(Self {
            current: RwLock::new(initial_config),
            reloader: Some(FileReloader {
                cert_path,
                key_path,
                builder: Arc::new(builder),
                last_mtimes: Mutex::new(initial_mtimes),
            }),
        })
    }

    /// Returns the currently active `ServerConfig` for a new TLS handshake.
    pub fn current(&self) -> Arc<ServerConfig> {
        self.current.read().unwrap().clone()
    }

    /// Immediately reloads the certificate and key from disk.
    ///
    /// If loading or parsing fails (for example, a half-written file during cert copy),
    /// logs a warning, keeps serving the last known good `ServerConfig`, and returns `Err`.
    pub fn reload_now(&self) -> Result<()> {
        let Some(reloader) = &self.reloader else {
            return Ok(());
        };
        let mtimes = (
            file_mtime(&reloader.cert_path),
            file_mtime(&reloader.key_path),
        );
        match (reloader.builder)() {
            Ok(next) => {
                *self.current.write().unwrap() = next;
                *reloader.last_mtimes.lock().unwrap() = mtimes;
                Ok(())
            }
            Err(error) => {
                eprintln!(
                    "WARNING: TLS certificate reload failed for {} (keeping last known good cert): {error:#}",
                    reloader.cert_path.display()
                );
                Err(error)
            }
        }
    }

    /// Checks whether `cert_path` or `key_path` mtime has changed since the last load.
    /// If changed, triggers [`Self::reload_now`] and returns `true` if the reload succeeded.
    pub fn check_mtime_and_reload(&self) -> bool {
        let Some(reloader) = &self.reloader else {
            return false;
        };
        let current_mtimes = (
            file_mtime(&reloader.cert_path),
            file_mtime(&reloader.key_path),
        );
        let prev = *reloader.last_mtimes.lock().unwrap();
        if current_mtimes == prev {
            return false;
        }
        self.reload_now().is_ok()
    }
}

fn file_mtime(path: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

/// Registry of all file-backed TLS acceptors in the process, driven by `SIGHUP`
/// and a periodic mtime check.
#[derive(Default)]
pub struct CertReloader {
    targets: Mutex<Vec<Weak<ReloadableTlsAcceptor>>>,
}

impl CertReloader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, acceptor: &Arc<ReloadableTlsAcceptor>) {
        if acceptor.reloader.is_some() {
            self.targets.lock().unwrap().push(Arc::downgrade(acceptor));
        }
    }

    /// Forces a reload of all registered file-backed TLS acceptors.
    /// Returns the number of acceptors successfully reloaded.
    pub fn reload_all(&self) -> usize {
        let live = self.live_targets();
        let mut reloaded = 0;
        for target in live {
            if target.reload_now().is_ok() {
                reloaded += 1;
            }
        }
        reloaded
    }

    /// Checks mtime for all registered acceptors and reloads any whose files changed.
    /// Returns the number of acceptors reloaded.
    pub fn check_mtime_all(&self) -> usize {
        let live = self.live_targets();
        let mut reloaded = 0;
        for target in live {
            if target.check_mtime_and_reload() {
                reloaded += 1;
            }
        }
        reloaded
    }

    fn live_targets(&self) -> Vec<Arc<ReloadableTlsAcceptor>> {
        let mut guard = self.targets.lock().unwrap();
        let mut live = Vec::with_capacity(guard.len());
        guard.retain(|weak| {
            if let Some(strong) = weak.upgrade() {
                live.push(strong);
                true
            } else {
                false
            }
        });
        live
    }

    /// Spawns a background task that reloads certs on `SIGHUP` (Unix) and on periodic
    /// mtime polling every `interval`, stopping cleanly when `shutdown` becomes `true`.
    #[allow(dead_code)]
    pub fn spawn_watcher(
        self: &Arc<Self>,
        interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let reloader = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick so we wait `interval` before the first poll.
            ticker.tick().await;

            #[cfg(unix)]
            let mut sighup =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

            loop {
                #[cfg(unix)]
                {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let n = reloader.check_mtime_all();
                            if n > 0 {
                                eprintln!("TLS certificate hot-reload: refreshed {n} inbound(s) after file change");
                            }
                        }
                        _ = async {
                            match sighup.as_mut() {
                                Some(sig) => { sig.recv().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            let n = reloader.reload_all();
                            eprintln!("TLS certificate hot-reload: SIGHUP reloaded {n} inbound(s)");
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let n = reloader.check_mtime_all();
                            if n > 0 {
                                eprintln!("TLS certificate hot-reload: refreshed {n} inbound(s) after file change");
                            }
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::{Credentials, Identity, SingleCredential};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::server::{NoServerSessionStorage, Tls13Tickets};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn make_self_signed(cn: &str) -> (String, String, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem(), cert.der().to_vec())
    }

    fn build_server_config(
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> Result<Arc<ServerConfig>> {
        let cert_pem = std::fs::read(cert_path)?;
        let key_pem = std::fs::read(key_path)?;
        let chain = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let identity = Identity::from_cert_chain(chain).context("empty cert chain")?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem)?;
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let creds = Credentials::from_der(Arc::new(identity), key, &provider)?;
        let mut cfg = ServerConfig::builder(provider)
            .with_no_client_auth()
            .with_server_credential_resolver(Arc::new(SingleCredential::from(creds)))?;
        cfg.send_tls13_tickets = Tls13Tickets { default: 0, max: 0 };
        cfg.session_storage = Arc::new(NoServerSessionStorage {});
        Ok(Arc::new(cfg))
    }

    fn build_client_config(trusted_der: &[u8]) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(trusted_der.to_vec()))
            .unwrap();
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        Arc::new(
            ClientConfig::builder(provider)
                .with_root_certificates(roots)
                .with_no_client_auth()
                .unwrap(),
        )
    }

    async fn connect_tls(
        addr: std::net::SocketAddr,
        sni: &str,
        client_cfg: Arc<ClientConfig>,
    ) -> std::io::Result<crate::tls_stream::TlsStream<rustls::client::ClientSide, TcpStream>> {
        let tcp = TcpStream::connect(addr).await?;
        let server_name = ServerName::try_from(sni.to_owned()).unwrap();
        crate::tls_stream::TlsStream::<rustls::client::ClientSide, TcpStream>::connect(
            tcp,
            client_cfg,
            server_name,
        )
        .await
    }

    #[tokio::test]
    async fn hot_reload_rotates_cert_while_existing_connection_stays_alive() {
        let dir = std::env::temp_dir().join(format!("xrust-cert-reload-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("server.crt");
        let key_path = dir.join("server.key");

        let (cert_a_pem, key_a_pem, cert_a_der) = make_self_signed("cert-a.example.test");
        let (cert_b_pem, key_b_pem, cert_b_der) = make_self_signed("cert-b.example.test");
        assert_ne!(cert_a_der, cert_b_der);

        std::fs::write(&cert_path, &cert_a_pem).unwrap();
        std::fs::write(&key_path, &key_a_pem).unwrap();

        let cp = cert_path.clone();
        let kp = key_path.clone();
        let acceptor = Arc::new(
            ReloadableTlsAcceptor::from_files(cert_path.clone(), key_path.clone(), move || {
                build_server_config(&cp, &kp)
            })
            .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let srv_acceptor = acceptor.clone();
        let server = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break; };
                        let tls = srv_acceptor.current();
                        tokio::spawn(async move {
                            if let Ok(mut stream) = crate::tls_stream::TlsStream::accept_masked(
                                tcp,
                                tls,
                                Vec::new(),
                                None,
                            ).await {
                                let mut buf = [0u8; 64];
                                while let Ok(n) = stream.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        // Connection 1 connects with cert A (verified exclusively against cert A root) and stays open.
        let mut conn1 = connect_tls(
            addr,
            "cert-a.example.test",
            build_client_config(&cert_a_der),
        )
        .await
        .expect("conn1 should verify against cert A");
        conn1.write_all(b"ping-1").await.unwrap();
        let mut reply = [0u8; 6];
        conn1.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-1");

        // Half-written / corrupt cert file must fail reload and keep serving cert A.
        std::fs::write(&cert_path, b"-----BEGIN CERTIFICATE-----\ntruncated").unwrap();
        assert!(acceptor.reload_now().is_err());
        let _conn_still_a = connect_tls(
            addr,
            "cert-a.example.test",
            build_client_config(&cert_a_der),
        )
        .await
        .expect("server must keep serving cert A after failed reload");

        // Now overwrite with cert B + key B and trigger reload.
        std::fs::write(&cert_path, &cert_b_pem).unwrap();
        std::fs::write(&key_path, &key_b_pem).unwrap();
        acceptor.reload_now().unwrap();

        // Connection trusting only cert A must now fail, while connection 2 trusting cert B succeeds.
        assert!(
            connect_tls(
                addr,
                "cert-a.example.test",
                build_client_config(&cert_a_der)
            )
            .await
            .is_err(),
            "new handshake should no longer present cert A"
        );
        let mut conn2 = connect_tls(
            addr,
            "cert-b.example.test",
            build_client_config(&cert_b_der),
        )
        .await
        .expect("conn2 should immediately verify against rotated cert B");
        conn2.write_all(b"ping-2").await.unwrap();
        conn2.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-2");

        // Connection 1 is still alive and transfers data cleanly!
        conn1.write_all(b"alive1").await.unwrap();
        conn1.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"alive1");

        let _ = stop_tx.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
