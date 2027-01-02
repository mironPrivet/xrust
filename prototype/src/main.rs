fn main() -> anyhow::Result<()> {
    // Disable Transparent Huge Pages for this process before Tokio spawns its
    // worker threads so 2 MiB thread stacks are not inflated into 2 MiB THPs on
    // Linux hosts with `transparent_hugepage=always` (which otherwise adds
    // ~10 MiB of idle AnonHugePages RSS even with jemalloc `thp:never`).
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }

    if let Some(result) = xrust::try_run_sync_cli() {
        return result;
    }

    let run_mode = is_run_mode(std::env::args().skip(1));
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .global_queue_interval(61)
        .build()?
        .block_on(xrust::run_cli());
    match result {
        Err(error) if run_mode => {
            // Go main/run.go: configuration/start errors exit with 23 so that
            // systemd's RestartPreventExitStatus=23 stops restart loops.
            println!("{}", xrust::i18n::failed_to_start(&error));
            std::process::exit(23);
        }
        other => other,
    }
}

/// True when the CLI arguments select the run/-test/-dump modes (the default
/// mode or an explicit `run`), as opposed to a utility subcommand.
fn is_run_mode(args: impl IntoIterator<Item = String>) -> bool {
    let mut iter = args.into_iter();
    let first = loop {
        match iter.next() {
            None => return false,
            Some(arg) if matches!(arg.as_str(), "--lang" | "-lang") => {
                let _ = iter.next();
            }
            Some(arg) if arg.starts_with("--lang=") || arg.starts_with("-lang=") => {}
            Some(arg) => break arg,
        }
    };
    !matches!(
        first.as_str(),
        "version"
            | "-version"
            | "--version"
            | "-v"
            | "help"
            | "-h"
            | "--help"
            | "api"
            | "tls"
            | "uuid"
            | "x25519"
            | "wg"
            | "ed25519"
            | "mldsa65"
            | "mlkem768"
            | "vlessenc"
            | "base64"
            | "convert"
            | "doctor"
            | "probe"
            | "bench"
    )
}

#[cfg(test)]
mod tests {
    use super::is_run_mode;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn run_mode_detection() {
        assert!(is_run_mode(args(&["-c", "config.json"])));
        assert!(is_run_mode(args(&["run", "-test"])));
        assert!(is_run_mode(args(&["check", "-c", "config.json"])));
        assert!(is_run_mode(args(&["config.json"])));
        assert!(!is_run_mode(args(&["api", "stats"])));
        assert!(!is_run_mode(args(&["uuid"])));
        assert!(!is_run_mode(args(&["version"])));
        assert!(!is_run_mode(args(&["doctor"])));
        assert!(!is_run_mode(args(&["probe", "example.com:443"])));
        assert!(!is_run_mode(args(&["bench", "--suite", "tcp"])));
        assert!(!is_run_mode(args(&[])));
    }
}
