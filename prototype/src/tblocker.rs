//! Built-in traffic blocker (`tblocker`): enforces per-rule `action`
//! (`blockTraffic`, `banIP`, `banUser`) with `ipBanDuration` / `userBanDuration`
//! (`s`, `m`, `h`, `d`) and immediately revokes active sessions of banned users.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use uuid::Uuid;

use crate::state::State;

const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(30 * 60);
const MAX_BAN_ENTRIES: usize = 65_536;
const SWEEP_MIN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleAction {
    pub block_traffic: bool,
    pub ban_ip: bool,
    pub ban_user: bool,
    pub ip_ban_duration: Duration,
    pub user_ban_duration: Duration,
}

impl RuleAction {
    pub fn compile(
        actions: &[String],
        ip_ban_duration: &str,
        user_ban_duration: &str,
    ) -> Result<Option<Self>> {
        if actions.is_empty() {
            ensure!(
                ip_ban_duration.is_empty() && user_ban_duration.is_empty(),
                "ipBanDuration/userBanDuration requires action"
            );
            return Ok(None);
        }
        let mut out = Self::default();
        for item in actions {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.to_ascii_lowercase().as_str() {
                "blocktraffic" => out.block_traffic = true,
                "banip" => out.ban_ip = true,
                "banuser" => out.ban_user = true,
                other => bail!(
                    "unsupported rule action {other:?}; expected blockTraffic, banIP, or banUser"
                ),
            }
        }
        if !out.block_traffic && !out.ban_ip && !out.ban_user {
            return Ok(None);
        }
        out.ip_ban_duration = if ip_ban_duration.is_empty() {
            DEFAULT_BAN_DURATION
        } else {
            parse_ban_duration(ip_ban_duration)?
        };
        out.user_ban_duration = if user_ban_duration.is_empty() {
            DEFAULT_BAN_DURATION
        } else {
            parse_ban_duration(user_ban_duration)?
        };
        Ok(Some(out))
    }
}

/// Parses durations with `s`, `m`, `h`, `d` units (including compound forms like `"1d12h"` or `"1h30m"`).
pub fn parse_ban_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    ensure!(!text.is_empty(), "empty ban duration");
    let mut total_secs: u64 = 0;
    let mut rest = text;
    while !rest.is_empty() {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .context("ban duration missing unit (s, m, h, d)")?;
        ensure!(digits_end > 0, "invalid ban duration: {text:?}");
        let value: u64 = rest[..digits_end]
            .parse()
            .with_context(|| format!("invalid ban duration: {text:?}"))?;
        let after_digits = &rest[digits_end..];
        let unit_end = after_digits
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(after_digits.len());
        let unit = &after_digits[..unit_end];
        let multiplier: u64 = match unit.to_ascii_lowercase().as_str() {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => bail!("unsupported ban duration unit {unit:?} in {text:?}; use s, m, h, or d"),
        };
        total_secs = total_secs
            .checked_add(
                value
                    .checked_mul(multiplier)
                    .context("ban duration overflow")?,
            )
            .context("ban duration overflow")?;
        rest = &after_digits[unit_end..];
    }
    ensure!(total_secs > 0, "ban duration must be positive");
    Ok(Duration::from_secs(total_secs))
}

#[derive(Default)]
struct BanTable {
    ips: HashMap<IpAddr, Instant>,
    emails: HashMap<String, Instant>,
    ids: HashMap<Uuid, Instant>,
    last_sweep: Option<Instant>,
}

impl BanTable {
    fn maybe_sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|prev| now.saturating_duration_since(prev) < SWEEP_MIN_INTERVAL)
        {
            return;
        }
        self.ips.retain(|_, until| *until > now);
        self.emails.retain(|_, until| *until > now);
        self.ids.retain(|_, until| *until > now);
        self.last_sweep = Some(now);
    }
}

pub struct BanRegistry {
    table: RwLock<BanTable>,
    state: RwLock<Weak<State>>,
    has_ip_bans: AtomicBool,
    has_user_bans: AtomicBool,
}

impl BanRegistry {
    fn new() -> Self {
        Self {
            table: RwLock::new(BanTable::default()),
            state: RwLock::new(Weak::new()),
            has_ip_bans: AtomicBool::new(false),
            has_user_bans: AtomicBool::new(false),
        }
    }

    pub fn attach_state(&self, state: &Arc<State>) {
        *self.state.write().unwrap() = Arc::downgrade(state);
    }

    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if !self.has_ip_bans.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        self.table
            .read()
            .unwrap()
            .ips
            .get(&ip)
            .is_some_and(|until| *until > now)
    }

    pub fn is_user_banned(&self, email: &str, id: Uuid) -> bool {
        if !self.has_user_bans.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        let table = self.table.read().unwrap();
        if !email.is_empty() && table.emails.get(email).is_some_and(|until| *until > now) {
            return true;
        }
        !id.is_nil() && table.ids.get(&id).is_some_and(|until| *until > now)
    }

    pub fn ban_ip(&self, ip: IpAddr, duration: Duration) {
        let now = Instant::now();
        let until = now + duration;
        let mut table = self.table.write().unwrap();
        if table.ips.len() >= MAX_BAN_ENTRIES && !table.ips.contains_key(&ip) {
            table.maybe_sweep(now);
            if table.ips.len() >= MAX_BAN_ENTRIES {
                return;
            }
        }
        let entry = table.ips.entry(ip).or_insert(until);
        if until > *entry {
            *entry = until;
        }
        self.has_ip_bans.store(true, Ordering::Release);
        crate::log::emit(
            crate::log::Level::Warning,
            &format!("tblocker: banned IP {ip} for {}s", duration.as_secs()),
        );
    }

    pub fn ban_user(&self, email: &str, id: Uuid, duration: Duration) {
        let now = Instant::now();
        let until = now + duration;
        {
            let mut table = self.table.write().unwrap();
            if table.emails.len() >= MAX_BAN_ENTRIES || table.ids.len() >= MAX_BAN_ENTRIES {
                table.maybe_sweep(now);
            }
            if !email.is_empty()
                && (table.emails.len() < MAX_BAN_ENTRIES || table.emails.contains_key(email))
            {
                let entry = table.emails.entry(email.to_owned()).or_insert(until);
                if until > *entry {
                    *entry = until;
                }
            }
            if !id.is_nil() && (table.ids.len() < MAX_BAN_ENTRIES || table.ids.contains_key(&id)) {
                let entry = table.ids.entry(id).or_insert(until);
                if until > *entry {
                    *entry = until;
                }
            }
            if !table.emails.is_empty() || !table.ids.is_empty() {
                self.has_user_bans.store(true, Ordering::Release);
            }
        }
        // Immediately terminate active sessions belonging to the banned user.
        if let Some(state) = self.state.read().unwrap().upgrade() {
            cancel_user_sessions(&state, email, id);
        }
        let label = if email.is_empty() {
            id.to_string()
        } else {
            email.to_owned()
        };
        crate::log::emit(
            crate::log::Level::Warning,
            &format!("tblocker: banned user {label} for {}s", duration.as_secs()),
        );
    }

    #[cfg(test)]
    pub fn clear(&self) {
        let mut table = self.table.write().unwrap();
        table.ips.clear();
        table.emails.clear();
        table.ids.clear();
        self.has_ip_bans.store(false, Ordering::Release);
        self.has_user_bans.store(false, Ordering::Release);
    }
}

fn cancel_user_sessions(state: &State, email: &str, id: Uuid) {
    let key = (!id.is_nil()).then(|| crate::state::user_key(id));
    for users in state.inbounds.read().unwrap().values() {
        let users = users.read().unwrap();
        for (uid, user) in users.iter() {
            if (!email.is_empty() && user.email == email) || key.is_some_and(|k| k == *uid) {
                user.kick();
            }
        }
    }
    for users in state.shadowsocks.read().unwrap().values() {
        let users = users.read().unwrap();
        for client in users.values() {
            if !email.is_empty() && client.user.email == email {
                client.user.kick();
            }
        }
    }
    for users in state.hysteria.read().unwrap().values() {
        let users = users.read().unwrap();
        for client in users.values() {
            if !email.is_empty() && client.user.email == email {
                client.user.kick();
            }
        }
    }
}

static GLOBAL: LazyLock<BanRegistry> = LazyLock::new(BanRegistry::new);

pub fn registry() -> &'static BanRegistry {
    &GLOBAL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ban_durations_with_s_m_h_d() {
        assert_eq!(parse_ban_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_ban_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_ban_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(
            parse_ban_duration("1d").unwrap(),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_ban_duration("1d2h30m10s").unwrap(),
            Duration::from_secs(86_400 + 7200 + 1800 + 10)
        );
        for bad in ["", "0s", "10", "10w", "-5s", "abc"] {
            assert!(parse_ban_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn compiles_comma_separated_rule_actions() {
        let action = RuleAction::compile(
            &["blockTraffic".into(), "banIP".into(), "banUser".into()],
            "10m",
            "2h",
        )
        .unwrap()
        .unwrap();
        assert!(action.block_traffic);
        assert!(action.ban_ip);
        assert!(action.ban_user);
        assert_eq!(action.ip_ban_duration, Duration::from_secs(600));
        assert_eq!(action.user_ban_duration, Duration::from_secs(7200));
        assert!(RuleAction::compile(&["unknownAction".into()], "", "").is_err());
    }

    #[test]
    fn ban_registry_blocks_and_expires() {
        let reg = BanRegistry::new();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let id = Uuid::new_v4();
        assert!(!reg.is_ip_banned(ip));
        assert!(!reg.is_user_banned("alice@example.com", id));

        reg.ban_ip(ip, Duration::from_secs(60));
        reg.ban_user("alice@example.com", id, Duration::from_secs(60));
        assert!(reg.is_ip_banned(ip));
        assert!(reg.is_user_banned("alice@example.com", Uuid::nil()));
        assert!(reg.is_user_banned("", id));
    }
}
