//! `detona daemon` and `detona web serve`.

use crate::apply::MAX_REVISIONS;
use crate::cli::{DaemonArgs, WebServeArgs};
use crate::{load_config, load_config_text, load_presets};
use color_eyre::Result;
use color_eyre::eyre::{WrapErr, bail};
use detona_backend::{DryRunBackend, NftablesBackend};
use detona_core::{AuthPolicyConfig, FirewallConfig};
use detona_daemon::{
    DaemonConfig, DaemonSupervisor, FeedsConfig, WebListen, audit_observer, management_ip,
};
use detona_obs::{
    EventPipeline, MetricsRegistry, RevisionManager, SafeApplyController, SafeApplyOptions, Startup,
};
use detona_web::{Authenticator, UserRole, WebState, load_tls, resolve_bind_addrs};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

const EVENT_CAPACITY: usize = 4_096;
const DEV_ACCOUNTS: [(&str, &str, UserRole); 2] = [
    ("admin", "DetonaDev!2026", UserRole::Admin),
    ("secops", "SecOpsDev!2026", UserRole::SecOpsReadOnly),
];

/// Private directory for simulated state, removed on exit.
struct TempState(PathBuf);

impl TempState {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("detona-dev-{}", std::process::id()));
        // Fails if the path exists, so nobody can plant files or links there first.
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Resolves the Web UI address. Demo accounts have no MFA, so they never leave loopback.
fn web_address(cfg: &FirewallConfig, requested: Option<IpAddr>, dev: bool) -> Result<IpAddr> {
    let ip = match requested {
        Some(ip) => ip,
        None if dev => IpAddr::V4(Ipv4Addr::LOCALHOST),
        None => match management_ip(cfg) {
            Some(ip) => ip,
            None => bail!(
                "the web UI has no address: add a WireGuard tunnel with role `management`, or pass one explicitly"
            ),
        },
    };
    if dev && !ip.is_loopback() {
        bail!(
            "--allow-local-dev uses demo accounts without MFA and only works on loopback, not {ip}"
        );
    }
    Ok(ip)
}

fn web_listen(cfg: &FirewallConfig, requested: Option<IpAddr>, dev: bool) -> Result<WebListen> {
    let ip = web_address(cfg, requested, dev)?;
    let addrs = resolve_bind_addrs(&cfg.web_ui, Some(ip), None)?;
    // Demo mode speaks plain HTTP even if the config names a certificate for the real address.
    let tls = if dev {
        None
    } else {
        load_tls(&cfg.web_ui, ip)?
    };
    Ok(WebListen { addrs, tls })
}

fn authenticator(cfg: &FirewallConfig, auth_db: &Path, dev: bool) -> Result<Authenticator> {
    let idle = cfg.web_ui.session_idle_timeout_secs;
    let lifetime = cfg.web_ui.session_max_lifetime_secs;
    if !dev {
        return Authenticator::open(auth_db, cfg.auth.clone(), idle, lifetime).wrap_err(
            "no account can sign in to the web UI; run `detona setup` or pass --auth-db",
        );
    }
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let users = DEV_ACCOUNTS
        .iter()
        .map(|(name, password, role)| {
            let mut user = Authenticator::enroll_user(name, password, *role, "Detona", now)?;
            user.record.mfa_enrolled = false;
            Ok(user.record)
        })
        .collect::<Result<Vec<_>>>()?;
    let policy = AuthPolicyConfig {
        mfa_required: false,
        ..cfg.auth.clone()
    };
    Ok(Authenticator::with_users(policy, idle, lifetime, users))
}

fn announce_web(listen: &WebListen, simulation: bool, dev: bool) {
    let scheme = if listen.tls.is_some() {
        "https"
    } else {
        "http"
    };
    for addr in &listen.addrs {
        eprintln!("Web UI: {scheme}://{addr}");
    }
    if simulation {
        eprintln!("  Simulation: nothing is applied to the kernel.");
    }
    if dev {
        for (name, password, role) in DEV_ACCOUNTS {
            eprintln!("  Demo account: {name} / {password} ({})", role.label());
        }
    }
}

/// Resolves on `SIGINT` or `SIGTERM`, which is what systemd sends on stop.
fn stop_signals() -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

/// Runs `main` and does not wait for blocking work, such as a download, that outlives it.
fn block_on<T>(main: impl Future<Output = Result<T>>) -> Result<T> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(main);
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

pub(crate) fn web(config: Option<&Path>, args: &WebServeArgs) -> Result<ExitCode> {
    let mut cfg = load_config(config)?;
    if let Some(port) = args.port {
        cfg.web_ui.port = port;
    }
    let listen = web_listen(&cfg, args.bind, args.allow_local_dev)?;
    let auth = authenticator(&cfg, &args.auth_db, args.allow_local_dev)?;
    let temp = TempState::new()?;
    let control = SafeApplyController::new(
        Box::new(DryRunBackend::new()),
        RevisionManager::new(temp.0.join("revisions"), MAX_REVISIONS),
        SafeApplyOptions::default(),
    );
    control.start(&toml::to_string(&cfg)?)?;
    let state = WebState::new(
        auth,
        Arc::new(control),
        Arc::new(MetricsRegistry::new()),
        load_presets(&args.presets).threat_feeds,
        true,
    );
    block_on(async move {
        let stop = stop_signals()?;
        let listener = tokio::net::TcpListener::bind(listen.addrs[0]).await?;
        announce_web(&listen, true, args.allow_local_dev);
        detona_web::serve(listener, listen.tls, state, stop).await?;
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn daemon(config: Option<&Path>, args: DaemonArgs) -> Result<ExitCode> {
    let dev = args.allow_local_dev;
    let temp = if dev { Some(TempState::new()?) } else { None };
    let raw = match config {
        Some(path) => load_config_text(path)?.0,
        None if dev => toml::to_string(&FirewallConfig::built_in_example())?,
        None => bail!("`detona daemon` enforces rules, so it needs an explicit --config"),
    };
    if dev {
        web_address(&FirewallConfig::from_toml_str(&raw)?, args.web_bind, true)?;
    }
    let in_temp = |name: &str| temp.as_ref().map(|t| t.0.join(name));
    let or = |given: Option<PathBuf>, name: &str, default: &str| {
        given
            .or_else(|| in_temp(name))
            .unwrap_or_else(|| default.into())
    };

    let hostname = hostname();
    let events = Arc::new(EventPipeline::new(EVENT_CAPACITY));
    let options = SafeApplyOptions {
        config_path: if dev {
            None
        } else {
            config.map(Path::to_path_buf)
        },
        observer: Some(audit_observer(Arc::clone(&events), hostname.clone())),
        ..SafeApplyOptions::default()
    };
    let revisions = in_temp("revisions").unwrap_or(args.revisions_dir);
    let control = SafeApplyController::new(
        if dev {
            Box::new(DryRunBackend::new())
        } else {
            Box::new(NftablesBackend::new())
        },
        RevisionManager::new(revisions, MAX_REVISIONS),
        options,
    );
    // Rules first: a broken web UI must not leave the network unprotected.
    match control
        .start(&raw)
        .wrap_err("the firewall rules were not loaded")?
    {
        Startup::Initial => eprintln!("First start: the configuration was applied and confirmed."),
        Startup::Confirmed {
            file_differs,
            recovered,
        } => {
            if recovered {
                eprintln!(
                    "An unconfirmed apply was interrupted; the last confirmed rules are back."
                );
            }
            if file_differs {
                eprintln!(
                    "WARN: the config file has changes that were never applied. The last confirmed revision is active; run `detona apply` to use the file."
                );
            }
        }
    }

    let state = {
        let Some(cfg) = control.active() else {
            bail!("no active configuration")
        };
        let presets = load_presets(&args.presets);
        let web = if cfg.web_ui.enabled || args.web_bind.is_some() || dev {
            Some(web_listen(&cfg, args.web_bind, dev)?)
        } else {
            None
        };
        let auth = if web.is_some() {
            authenticator(&cfg, &args.auth_db, dev)?
        } else {
            Authenticator::with_users(cfg.auth.clone(), 0, 0, Vec::new())
        };
        let feeds = (!dev && args.feed_profile != "none").then(|| FeedsConfig {
            feeds: presets
                .feeds_for_profile(&args.feed_profile)
                .into_iter()
                .cloned()
                .collect(),
            guardrails: presets.feed_guardrails.clone(),
            cache_dir: args.feeds_dir,
        });
        if feeds.as_ref().is_some_and(|f| f.feeds.is_empty()) {
            eprintln!(
                "WARN: no threat feed has the profile `{}`.",
                args.feed_profile
            );
        }
        let state = WebState::new(
            auth,
            Arc::new(control),
            Arc::new(MetricsRegistry::new()),
            presets.threat_feeds,
            dev,
        );
        (state, web, feeds)
    };
    let (state, web, feeds) = state;
    let daemon_cfg = DaemonConfig {
        hostname,
        ipc_socket_path: or(args.ipc_socket, "detonad.sock", "/run/detona/detonad.sock"),
        event_log_path: or(
            args.event_log,
            "events.jsonl",
            "/var/log/detona/events.jsonl",
        ),
        syslog_udp_target: None,
        web,
        feeds,
    };
    eprintln!(
        "detonad: control socket {}",
        daemon_cfg.ipc_socket_path.display()
    );
    if let Some(listen) = &daemon_cfg.web {
        announce_web(listen, dev, dev);
    }
    let supervisor = Arc::new(DaemonSupervisor::new(daemon_cfg, state, events));
    block_on(async move {
        let signals = stop_signals()?;
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            signals.await;
            let _ = stop.send(true);
        });
        supervisor.run(stopped).await?;
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "detona-edge".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_mode_only_listens_on_loopback() {
        let cfg = FirewallConfig::built_in_example();
        let address =
            |ip: Option<&str>, dev| web_address(&cfg, ip.map(|i| i.parse().unwrap()), dev);
        for loopback in ["127.0.0.1", "::1"] {
            assert!(address(Some(loopback), true).is_ok());
        }
        assert_eq!(
            address(None, true).unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        for exposed in ["192.168.1.1", "0.0.0.0", "::", "10.250.0.1"] {
            assert!(address(Some(exposed), true).is_err(), "{exposed}");
        }
        assert!(
            address(None, false).is_err(),
            "no management tunnel to listen on"
        );
    }

    #[test]
    fn web_ui_without_accounts_does_not_start() {
        let cfg = FirewallConfig::built_in_example();
        assert!(authenticator(&cfg, Path::new("/nonexistent/auth.db"), false).is_err());
    }
}
