use super::*;
use crate::feeds::test_support;
use detona_backend::DryRunBackend;
use detona_core::AuthPolicyConfig;
use detona_intel::{FeedGuardrails, FeedPresetsCatalog};
use detona_obs::{
    ApplyStatus, EventRecord, MetricsRegistry, RevisionManager, SafeApplyController,
    SafeApplyOptions, SecurityEvent, Severity,
};
use detona_web::Authenticator;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

const EDGE_TOML: &str = include_str!("../../../configs/detona.edge.example.toml");

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("detonad-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn supervisor(dir: &Path, web: Option<WebListen>) -> Arc<DaemonSupervisor> {
    let events = Arc::new(EventPipeline::new(64));
    let control = SafeApplyController::new(
        Box::new(DryRunBackend::new()),
        RevisionManager::new(dir.join("revisions"), 10),
        SafeApplyOptions {
            observer: Some(audit_observer(Arc::clone(&events), "test".to_owned())),
            ..SafeApplyOptions::default()
        },
    );
    control.start(EDGE_TOML).unwrap();
    let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, None);
    let metrics = Arc::new(MetricsRegistry::new());
    let state = WebState::new(auth, Arc::new(control), metrics, Vec::new(), true);
    let config = DaemonConfig {
        hostname: "test".to_owned(),
        ipc_socket_path: dir.join("d.sock"),
        event_log_path: dir.join("events.jsonl"),
        syslog_udp_target: None,
        web,
        feeds: None,
    };
    Arc::new(DaemonSupervisor::new(config, state, events))
}

async fn call(dir: &Path, request: IpcRequest) -> Result<serde_json::Value, String> {
    let path = dir.join("d.sock");
    for _ in 0..100 {
        if path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::task::spawn_blocking(move || ipc::call(&path, &request).unwrap().into_result())
        .await
        .unwrap()
}

#[tokio::test]
async fn control_socket_applies_and_confirms_and_shutdown_flushes_events() {
    let dir = Dir::new();
    let sup = supervisor(&dir.0, None);
    let (stop, stopped) = watch::channel(false);
    let daemon = tokio::spawn(Arc::clone(&sup).run(stopped));

    let status = call(&dir.0, IpcRequest::Status).await.unwrap();
    assert_eq!(
        (&status["service"], &status["ipsec_tunnels"]),
        (&"detonad".into(), &1.into())
    );
    let topology = call(&dir.0, IpcRequest::VpnTopology).await.unwrap();
    assert!(topology["nodes"].as_array().unwrap().len() >= 3);

    let mut edited = FirewallConfig::from_toml_str(EDGE_TOML).unwrap();
    edited.policies.pop();
    let apply = IpcRequest::Apply {
        toml: toml::to_string(&edited).unwrap(),
        confirm_timeout_secs: Some(60),
    };
    call(&dir.0, apply.clone()).await.unwrap();
    assert!(
        call(&dir.0, apply)
            .await
            .unwrap_err()
            .contains("awaiting confirmation")
    );
    let phase = call(&dir.0, IpcRequest::ApplyStatus).await.unwrap();
    assert_eq!(phase["phase"], "confirming");
    call(&dir.0, IpcRequest::Confirm).await.unwrap();
    assert_eq!(sup.state.control.status(), ApplyStatus::Idle);
    assert_eq!(*sup.state.active(), edited);

    sup.events.emit(EventRecord::now(
        "test",
        Severity::Notice,
        SecurityEvent::GatewayTransition {
            gateway: "last-moment".to_owned(),
            from: "Up".to_owned(),
            to: "Down".to_owned(),
            rtt_ms: 0.0,
            loss_pct: 100.0,
        },
    ));
    stop.send(true).unwrap();
    daemon.await.unwrap().unwrap();
    let log = std::fs::read_to_string(dir.0.join("events.jsonl")).unwrap();
    assert!(
        log.contains("last-moment") && log.contains("\"confirm\""),
        "{log}"
    );
    assert!(!dir.0.join("d.sock").exists());
}

#[tokio::test]
async fn stopping_the_daemon_undoes_unconfirmed_rules() {
    let dir = Dir::new();
    let sup = supervisor(&dir.0, None);
    let confirmed = sup.state.active();
    let (stop, stopped) = watch::channel(false);
    let daemon = tokio::spawn(Arc::clone(&sup).run(stopped));
    let mut edited = (*confirmed).clone();
    edited.policies.pop();
    let apply = IpcRequest::Apply {
        toml: toml::to_string(&edited).unwrap(),
        confirm_timeout_secs: Some(60),
    };
    call(&dir.0, apply).await.unwrap();
    stop.send(true).unwrap();
    daemon.await.unwrap().unwrap();
    assert_eq!(*sup.state.active(), *confirmed);
    let log = std::fs::read_to_string(dir.0.join("events.jsonl")).unwrap();
    assert!(log.contains("manual_rollback"), "{log}");
}

#[tokio::test]
async fn socket_path_never_replaces_a_file_or_a_running_daemon() {
    let dir = Dir::new();
    let path = dir.0.join("d.sock");
    std::fs::write(&path, "precious").unwrap();
    assert!(matches!(
        ipc::bind(&path),
        Err(DaemonError::NotASocket { .. })
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "precious");
    std::fs::remove_file(&path).unwrap();

    let running = ipc::bind(&path).unwrap();
    assert!(matches!(
        ipc::bind(&path),
        Err(DaemonError::AlreadyRunning { .. })
    ));
    drop(running);
    assert!(ipc::bind(&path).is_ok(), "a stale socket is replaced");
}

#[tokio::test]
async fn unwritable_event_log_is_counted_and_retried() {
    let dir = Dir::new();
    let sup = supervisor(&dir.0, None);
    let log = dir.0.join("events.jsonl");
    std::fs::create_dir(&log).unwrap();
    let (stop, stopped) = watch::channel(false);
    let sink = tokio::spawn(events::EventSink::new(&sup).run(stopped));
    let failures = || sup.state.metrics.render_prometheus();
    while !failures().contains("detona_event_write_failures_total 1") {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    std::fs::remove_dir(&log).unwrap();
    stop.send(true).unwrap();
    sink.await.unwrap();
    assert!(std::fs::read_to_string(&log).unwrap().contains("startup"));
}

#[tokio::test]
async fn web_ui_that_cannot_listen_is_an_error() {
    let dir = Dir::new();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let web = WebListen {
        addrs: vec![taken.local_addr().unwrap()],
        tls: None,
    };
    let (_stop, stopped) = watch::channel(false);
    let result = supervisor(&dir.0, Some(web)).run(stopped).await;
    assert!(matches!(result, Err(DaemonError::WebBind { .. })));
}

#[test]
fn management_address_comes_from_the_management_tunnel() {
    let cfg = FirewallConfig::from_toml_str(EDGE_TOML).unwrap();
    assert_eq!(management_ip(&cfg), Some("10.250.0.1".parse().unwrap()));
    assert_eq!(management_ip(&FirewallConfig::built_in_example()), None);
}

#[tokio::test]
async fn cached_feeds_load_by_direction_without_blocking_vpn_peers() {
    let dir = Dir::new();
    let sup = supervisor(&dir.0, None);
    let catalog = include_str!("../../../configs/feeds.presets.toml");
    let mut feeds = FeedPresetsCatalog::from_toml_str(catalog)
        .unwrap()
        .threat_feeds;
    feeds.retain(|f| f.format == detona_intel::FeedFormat::PlainIpCidr);
    feeds.truncate(2);
    for (feed, (name, direction)) in feeds.iter_mut().zip([
        ("inbound", detona_intel::FeedDirection::InboundOnly),
        ("both", detona_intel::FeedDirection::Both),
    ]) {
        feed.name = name.to_owned();
        feed.direction = direction;
        feed.action = detona_core::Action::Drop;
    }
    let mut domains = feeds[0].clone();
    domains.name = "domains".to_owned();
    domains.format = detona_intel::FeedFormat::Domains;
    feeds.push(domains);
    // 198.51.100.25 is the remote IPsec gateway in the example.
    std::fs::write(dir.0.join("inbound.txt"), "192.0.2.0/24\n198.51.100.0/24\n").unwrap();
    std::fs::write(dir.0.join("both.txt"), "203.0.113.0/24\n2001:db8::/32\n").unwrap();
    let cfg = FeedsConfig {
        feeds,
        guardrails: FeedGuardrails::default(),
        cache_dir: dir.0.clone(),
    };
    test_support::sync_from_cache(cfg, &sup);

    let status = sup.state.metrics.feeds();
    assert_eq!((status["inbound"].entries, status["both"].entries), (1, 2));
    assert!(status["inbound"].error.is_none());
    assert!(
        status["domains"]
            .error
            .as_ref()
            .unwrap()
            .contains("not enforced")
    );
}

#[test]
fn feeds_are_only_downloaded_over_https() {
    let err = test_support::try_download("http://127.0.0.1:9/feed").unwrap_err();
    assert!(err.contains("https"), "{err}");
}

/// Run with `cargo test -p detona-daemon -- --ignored`.
#[test]
#[ignore = "needs internet access"]
fn downloads_a_real_feed_over_https() {
    test_support::try_download("https://www.spamhaus.org/drop/drop.txt").unwrap();
}

#[tokio::test]
async fn probes_leave_through_the_given_interface() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // A closed port still answers, so the path is up.
    probes::connect_through("lo", None, closed).await.unwrap();
    assert!(
        probes::connect_through("missing0", None, closed)
            .await
            .is_err()
    );
}
