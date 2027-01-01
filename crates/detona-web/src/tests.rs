//! End-to-end tests of the console router.

use crate::auth::{AdminUserRecord, Authenticator, UserRole, generate_totp_code};
use crate::components::vpn_topology::VpnTopologyGraph;
use crate::http::{CSRF_HEADER, SESSION_COOKIE_NAME};
use crate::server::{WebError, build_router, resolve_bind_addrs, serve};
use crate::state::{WebState, now_unix};
use crate::tls::load_tls;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{CONTENT_TYPE, COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use detona_backend::{CounterSnapshot, DryRunBackend};
use detona_core::{Action, AuthPolicyConfig, FirewallConfig, UiBindPolicy, WebUiConfig};
use detona_intel::ThreatFeedConfig;
use detona_obs::{
    AuditAction, FeedStatus, MetricsRegistry, RevisionManager, SafeApplyController,
    SafeApplyOptions,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};
use tower::ServiceExt;

#[test]
fn bind_policy_forbids_wildcard_0_0_0_0() {
    let cfg = WebUiConfig {
        enabled: true,
        port: 8443,
        bind_policy: UiBindPolicy::VpnOnly,
        ..WebUiConfig::default()
    };
    assert_eq!(
        resolve_bind_addrs(&cfg, Some("0.0.0.0".parse().unwrap()), None).unwrap_err(),
        WebError::InsecureBindAddress("0.0.0.0".parse().unwrap())
    );

    let ok = resolve_bind_addrs(&cfg, Some("10.250.0.1".parse().unwrap()), None).unwrap();
    assert_eq!(ok, vec!["10.250.0.1:8443".parse().unwrap()]);
}

const SCRIPTS: [&str; 3] = ["theme.js", "console.js", "vpn-topology-3d.js"];
const VIEWS: [&str; 7] = [
    "/ui/overview",
    "/ui/vpn-topology",
    "/ui/vpn-topology/node/detona-gw",
    "/ui/policies",
    "/ui/feeds",
    "/ui/metrics",
    "/ui/rbac",
];

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }

    fn session_cookie(&self) -> String {
        self.header("set-cookie")
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }
}

/// Sends one request as `client`: empty, a cookie, or `cookie|csrf-token`.
async fn send(app: &Router, method: &str, uri: &str, client: &str, body: &str) -> Reply {
    let (cookie, csrf) = client.split_once('|').unwrap_or((client, ""));
    let content_type = if body.starts_with('{') {
        "application/json"
    } else {
        "application/x-www-form-urlencoded"
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(COOKIE, cookie)
                .header(CSRF_HEADER, csrf)
                .header(CONTENT_TYPE, content_type)
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

async fn get_ok(app: &Router, uri: &str, cookie: &str) -> String {
    let reply = send(app, "GET", uri, cookie, "").await;
    assert_eq!(reply.status, StatusCode::OK, "{uri} failed");
    reply.body
}

const EDGE_TOML: &str = include_str!("../../../configs/detona.edge.example.toml");
const PASSWORD: &str = "StrongPassw0rd!2026";

fn edge_config() -> FirewallConfig {
    FirewallConfig::from_toml_str(EDGE_TOML).unwrap()
}

/// Directory removed when the test ends.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("detona-web-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn config(&self) -> PathBuf {
        self.0.join("detona.toml")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Dry-run controller that has already applied and confirmed the edge example.
fn control(dir: &Dir) -> Arc<SafeApplyController> {
    let control = SafeApplyController::new(
        Box::new(DryRunBackend::new()),
        RevisionManager::new(dir.0.join("revisions"), 50),
        SafeApplyOptions {
            config_path: Some(dir.config()),
            ..SafeApplyOptions::default()
        },
    );
    control.start(EDGE_TOML).unwrap();
    Arc::new(control)
}

fn state_with(dir: &Dir, auth: Authenticator) -> Arc<WebState> {
    WebState::new(
        auth,
        control(dir),
        Arc::new(MetricsRegistry::new()),
        Vec::new(),
        false,
    )
}

struct Console {
    dir: Dir,
    state: Arc<WebState>,
    app: Router,
    admin: String,
    secops: String,
}

/// Builds an app with one session per role, skipping password and MFA steps.
fn console() -> Console {
    // Enrollment hashes a password plus every recovery code, so share it between tests.
    static USERS: LazyLock<Vec<AdminUserRecord>> = LazyLock::new(|| {
        [
            ("admin", UserRole::Admin),
            ("secops", UserRole::SecOpsReadOnly),
        ]
        .map(|(name, role)| {
            Authenticator::enroll_user(name, PASSWORD, role, "Detona", now_unix())
                .unwrap()
                .record
        })
        .to_vec()
    });
    let policy = AuthPolicyConfig {
        mfa_required: false,
        ..AuthPolicyConfig::default()
    };
    let auth = Authenticator::with_users(policy, 900, 28_800, USERS.clone());
    let client = |name: &str| {
        let session = auth
            .login_step1(name, PASSWORD, now_unix())
            .unwrap()
            .session
            .unwrap();
        format!(
            "{SESSION_COOKIE_NAME}={}|{}",
            session.session_token, session.csrf_token
        )
    };
    let (admin, secops) = (client("admin"), client("secops"));
    let dir = Dir::new();
    let state = state_with(&dir, auth);
    let app = build_router(Arc::clone(&state));
    Console {
        dir,
        state,
        app,
        admin,
        secops,
    }
}

/// Completes the JSON password + TOTP flow and returns the session cookie.
async fn mfa_login(app: &Router, user: &str, password: &str, secret: &str) -> String {
    let body = serde_json::json!({ "username": user, "password": password }).to_string();
    let step1 = send(app, "POST", "/api/v1/auth/login", "", &body).await;
    let v: serde_json::Value = serde_json::from_str(&step1.body).unwrap();
    let code = generate_totp_code(secret, now_unix()).unwrap();
    let body = serde_json::json!({
        "mfa_challenge_token": v["mfa_challenge_token"].as_str().unwrap(),
        "code": code,
    })
    .to_string();
    let step2 = send(app, "POST", "/api/v1/auth/mfa/verify", "", &body).await;
    assert_eq!(step2.status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&step2.body).unwrap();
    assert!(
        v.get("session_token").is_none(),
        "the token belongs in the HttpOnly cookie only"
    );
    format!(
        "{}|{}",
        step2.session_cookie(),
        v["csrf_token"].as_str().unwrap()
    )
}

#[tokio::test]
async fn serves_htmx_shell_vendored_threejs_and_prometheus_metrics() {
    let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, None);
    let dir = Dir::new();
    let state = state_with(&dir, auth);
    state.metrics.set_conntrack_active(Some(9));
    let app = build_router(state);

    let html = get_ok(&app, "/", "").await;
    assert!(html.contains("hx-post=\"/ui/auth/login\""));
    for asset in [
        "/assets/vendor/htmx.min.js",
        "/assets/vendor/three.min.js",
        "/assets/vpn-topology-3d.js",
        "/assets/console.js",
        "/assets/theme.js",
        "/assets/style.css",
        "/assets/favicon.svg",
    ] {
        assert!(html.contains(asset), "{asset} not linked");
        get_ok(&app, asset, "").await;
    }
    assert!(
        get_ok(&app, "/metrics", "")
            .await
            .contains("detona_conntrack_active_sessions 9")
    );
}

#[tokio::test]
async fn every_response_carries_a_strict_csp_and_csp_safe_markup() {
    let Console {
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    for uri in VIEWS.into_iter().chain([
        "/",
        "/metrics",
        "/assets/style.css",
        "/assets/missing.css",
        "/ui/search?q=lan",
        "/api/v1/vpn/topology",
    ]) {
        let reply = send(&app, "GET", uri, &admin, "").await;
        assert_eq!(
            reply.header("content-security-policy"),
            "default-src 'self'",
            "{uri}"
        );
        if reply.header("content-type").starts_with("text/html") {
            for forbidden in [" style=", "<style", " onclick=", "javascript:", "<script>"] {
                assert!(
                    !reply.body.contains(forbidden),
                    "{uri} contains {forbidden}"
                );
            }
        }
    }
}

#[tokio::test]
async fn assets_and_views_satisfy_the_anti_slop_contract() {
    let Console {
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    let css = get_ok(&app, "/assets/style.css", "").await;
    for required in [
        "prefers-reduced-motion: reduce",
        ":focus-visible",
        "tabular-nums",
        "scroll-padding-top",
        "[data-theme=\"light\"]",
    ] {
        assert!(css.contains(required), "style.css lacks {required}");
    }

    let mut sources = vec![css];
    for script in SCRIPTS {
        let js = get_ok(&app, &format!("/assets/{script}"), "").await;
        for sink in [
            "insertAdjacentHTML",
            "innerHTML =",
            "outerHTML =",
            "document.write",
            "eval(",
        ] {
            assert!(!js.contains(sink), "{script} uses {sink}");
        }
        sources.push(js);
    }
    for uri in VIEWS {
        sources.push(get_ok(&app, uri, &admin).await);
    }
    for source in &sources {
        let lower = source.to_lowercase();
        for banned in [
            "a855f7",
            "6366f1",
            "818cf8",
            "c084fc",
            "purple",
            "indigo",
            "violet",
            "gradient",
            "backdrop-filter",
        ] {
            assert!(!lower.contains(banned), "found banned token {banned}");
        }
    }

    let scene = get_ok(&app, "/assets/vpn-topology-3d.js", "").await;
    for required in [
        "prefers-reduced-motion: reduce",
        "IntersectionObserver",
        "document.hidden",
    ] {
        assert!(scene.contains(required), "3D scene lacks {required}");
    }
}

#[tokio::test]
async fn shell_exposes_landmarks_skip_link_and_current_page() {
    let Console {
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    let signed_in = get_ok(&app, "/", &admin).await;
    for required in [
        "Skip to main content",
        "<aside class=\"sidebar\" aria-label=\"Primary navigation\"",
        "<nav ",
        "aria-current=\"page\"",
        "<dialog id=\"mobile-nav-drawer\"",
        "<dialog id=\"cmd-palette\"",
    ] {
        assert!(signed_in.contains(required), "shell lacks {required}");
    }
    for html in [signed_in, get_ok(&app, "/", "").await] {
        assert_eq!(html.matches("<main id=\"workspace\"").count(), 1);
        assert_eq!(html.matches("<header").count(), 1);
        assert_eq!(html.matches("<footer").count(), 1);
    }
}

#[tokio::test]
async fn api_and_htmx_components_enforce_mfa_rbac_and_render_3d_vpn_topology() {
    let now = now_unix();
    let admin = Authenticator::enroll_admin("admin", "StrongPassw0rd!2026", "Detona", now).unwrap();
    let secops = Authenticator::enroll_user(
        "secops",
        "SecOpsPassw0rd!2026",
        UserRole::SecOpsReadOnly,
        "Detona",
        now,
    )
    .unwrap();
    let admin_secret = admin.record.totp_secret_base32.clone();
    let secops_secret = secops.record.totp_secret_base32.clone();
    let dir = Dir::new();
    let auth = Authenticator::with_users(
        AuthPolicyConfig::default(),
        900,
        28_800,
        vec![admin.record, secops.record],
    );
    let app = build_router(state_with(&dir, auth));

    let admin_cookie = mfa_login(&app, "admin", "StrongPassw0rd!2026", &admin_secret).await;
    let topology = get_ok(&app, "/api/v1/vpn/topology", &admin_cookie).await;
    let graph: VpnTopologyGraph = serde_json::from_str(&topology).unwrap();
    for kind in ["gateway", "wireguard", "ipsec_site"] {
        assert!(graph.nodes.iter().any(|n| n.kind == kind), "missing {kind}");
    }
    assert!(graph.edges.iter().all(|e| e.rtt_ms.is_none()));
    assert!(graph.nodes.iter().all(|n| n.kind != "openvpn"));
    for uri in VIEWS {
        get_ok(&app, uri, &admin_cookie).await;
    }

    let add = "id=999&name=AllowDNS&direction=forward&src_zone=LAN&dst_zone=WAN&protocol=udp&dst_port=53&action=accept&log=true";
    let reply = send(&app, "POST", "/ui/policies", &admin_cookie, add).await;
    assert_eq!(reply.status, StatusCode::OK);

    let secops_cookie = mfa_login(&app, "secops", "SecOpsPassw0rd!2026", &secops_secret).await;
    let bad = "id=1001&name=Bad&protocol=tcp&action=drop";
    let reply = send(&app, "POST", "/ui/policies", &secops_cookie, bad).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn read_only_role_cannot_reach_any_policy_mutation() {
    let Console {
        state,
        app,
        secops,
        dir: _dir,
        ..
    } = console();
    for (method, uri) in [
        ("POST", "/ui/policies/10/toggle"),
        ("DELETE", "/ui/policies/10"),
        ("POST", "/ui/policies/safe-apply"),
        ("POST", "/ui/policies/discard"),
        ("POST", "/ui/policies/confirm"),
        ("POST", "/ui/policies/revert"),
    ] {
        let reply = send(&app, method, uri, &secops, "").await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(reply.header("hx-reswap"), "none");
        let reply = send(&app, method, uri, "", "").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    assert_eq!(state.active().policies, edge_config().policies);
}

#[tokio::test]
async fn auth_failures_and_expired_sessions_target_the_right_container() {
    let Console { app, dir: _dir, .. } = console();
    let bad = send(
        &app,
        "POST",
        "/ui/auth/login",
        "",
        "username=admin&password=x",
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.header("hx-retarget"), "#auth-container");
    assert!(bad.body.contains("role=\"alert\" tabindex=\"-1\""));
    assert!(bad.body.contains("aria-describedby=\"auth-error\""));

    let good = "username=admin&password=StrongPassw0rd%212026";
    let good = send(&app, "POST", "/ui/auth/login", "", good).await;
    assert_eq!(good.header("hx-retarget"), "#app-root");

    let expired = send(&app, "GET", "/ui/overview/kpis", "", "").await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.header("hx-retarget"), "#app-root");
}

/// Valid form fields that individual cases override.
fn policy_form(overrides: &[(&str, &str)]) -> String {
    let mut fields = [
        ("id", "900"),
        ("name", "a"),
        ("direction", "forward"),
        ("src_zone", "LAN"),
        ("dst_zone", "any"),
        ("protocol", "tcp"),
        ("dst_port", "443-444"),
        ("action", "accept"),
    ];
    for (key, value) in overrides {
        fields.iter_mut().find(|(k, _)| k == key).unwrap().1 = value;
    }
    fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[tokio::test]
async fn invalid_policy_input_is_reported_and_never_creates_a_rule() {
    let Console {
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    for (overrides, field) in [
        (vec![("dst_port", "99999")], "policy-port"),
        (vec![("dst_port", "444-443")], "policy-port"),
        (vec![("dst_port", "abc")], "policy-port"),
        (vec![("protocol", "icmp")], "policy-port"),
        (vec![("id", "10")], "policy-id"),
        (vec![("id", "abc")], "policy-id"),
        (vec![("name", "+")], "policy-name"),
        (vec![("protocol", "gre")], "policy-protocol"),
        (vec![("action", "allow")], "policy-action"),
        (vec![("action", "")], "policy-action"),
        (vec![("direction", "")], "policy-direction"),
        (vec![("src_zone", "")], "policy-src-zone"),
        (vec![("dst_zone", "NOPE")], "policy-dst-zone"),
    ] {
        let body = policy_form(&overrides);
        let reply = send(&app, "POST", "/ui/policies", &admin, &body).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(reply.body.contains(&format!("href=\"#{field}\"")), "{body}");
        assert!(
            reply
                .body
                .contains(&format!("aria-describedby=\"{field}-error\""))
        );
    }
    let view = get_ok(&app, "/ui/policies", &admin).await;
    assert!(!view.contains("unapplied change") && !view.contains("policy-row-900"));
}

#[tokio::test]
async fn edits_stay_in_a_draft_until_applied() {
    let Console {
        state,
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    let post = |uri: &'static str| send(&app, "POST", uri, &admin, "");

    let added = send(&app, "POST", "/ui/policies", &admin, &policy_form(&[])).await;
    assert_eq!(added.status, StatusCode::OK);
    assert!(added.body.contains("1 unapplied change<"));
    assert!(added.body.contains("TCP/443-444"));
    assert!(added.body.contains("+++ draft rule 900: a"));
    let removed = send(&app, "DELETE", "/ui/policies/10", &admin, "").await;
    assert!(removed.body.contains("2 unapplied changes"));

    assert_eq!(state.active().policies, edge_config().policies);
    let api = get_ok(&app, "/api/v1/policies", &admin).await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&api).unwrap(),
        serde_json::to_value(edge_config().policies).unwrap()
    );

    assert_eq!(post("/ui/policies/discard").await.status, StatusCode::OK);
    assert_eq!(
        post("/ui/policies/discard").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        post("/ui/policies/safe-apply").await.status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn safe_apply_freezes_edits_then_confirms_or_reverts() {
    let Console {
        dir,
        state,
        app,
        admin,
        ..
    } = console();
    let original = edge_config().policies;
    let post = |uri: &'static str| send(&app, "POST", uri, &admin, "");

    post("/ui/policies/10/toggle").await;
    let apply = post("/ui/policies/safe-apply").await;
    assert!(apply.body.contains("data-countdown="));
    assert_ne!(state.active().policies, original);
    assert_eq!(
        post("/ui/policies/20/toggle").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        post("/ui/policies/discard").await.status,
        StatusCode::CONFLICT
    );
    let reverted = post("/ui/policies/revert").await;
    assert_eq!(reverted.status, StatusCode::OK);
    assert!(
        reverted.body.contains("1 unapplied change<"),
        "a rollback keeps the draft"
    );
    assert_eq!(state.active().policies, original);
    assert_eq!(std::fs::read_to_string(dir.config()).unwrap(), EDGE_TOML);

    post("/ui/policies/safe-apply").await;
    let confirmed = post("/ui/policies/confirm").await;
    assert_eq!(confirmed.status, StatusCode::OK);
    assert!(!confirmed.body.contains("unapplied change"));
    let saved = FirewallConfig::from_file(dir.config()).unwrap();
    assert_eq!(saved, *state.active());
    assert!(!saved.policies.iter().find(|p| p.id == 10).unwrap().enabled);
    assert_eq!(
        post("/ui/policies/revert").await.status,
        StatusCode::CONFLICT
    );

    let audit: Vec<_> = state
        .control
        .audit_events()
        .into_iter()
        .filter(|e| e.actor == "admin")
        .map(|e| e.action)
        .collect();
    use AuditAction::{Apply, Confirm, ManualRollback};
    assert_eq!(audit, [Apply, ManualRollback, Apply, Confirm]);
}

#[tokio::test]
async fn a_draft_is_not_applied_over_rules_changed_elsewhere() {
    let Console {
        state,
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    send(&app, "POST", "/ui/policies/10/toggle", &admin, "").await;
    let mut other = edge_config();
    other.policies.pop();
    state
        .control
        .apply(&toml::to_string(&other).unwrap(), "cli", None)
        .unwrap();

    let reply = send(&app, "POST", "/ui/policies/safe-apply", &admin, "").await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(state.active().policies, other.policies);
}

#[tokio::test]
async fn every_mutation_requires_the_csrf_token() {
    let Console {
        state,
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    let cookie = admin.split_once('|').unwrap().0;
    for (method, uri) in [
        ("POST", "/ui/policies"),
        ("POST", "/ui/policies/10/toggle"),
        ("DELETE", "/ui/policies/10"),
        ("POST", "/ui/policies/discard"),
        ("POST", "/ui/policies/safe-apply"),
        ("POST", "/ui/policies/confirm"),
        ("POST", "/ui/policies/revert"),
        ("POST", "/ui/auth/logout"),
    ] {
        for client in [cookie.to_owned(), format!("{cookie}|wrong")] {
            let reply = send(&app, method, uri, &client, &policy_form(&[])).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
    }
    assert_eq!(state.active().policies, edge_config().policies);

    let shell = get_ok(&app, "/", &admin).await;
    let token = admin.split_once('|').unwrap().1;
    assert!(shell.contains(&format!(
        "hx-headers=\"{{&quot;{CSRF_HEADER}&quot;:&quot;{token}"
    )));
    assert_eq!(
        send(&app, "POST", "/ui/auth/logout", &admin, "")
            .await
            .status,
        StatusCode::OK
    );
    let after = send(&app, "GET", "/ui/overview", &admin, "").await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn telemetry_is_pausable_timestamped_and_never_invents_values() {
    let Console {
        state,
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    for uri in ["/ui/overview", "/ui/metrics"] {
        let html = get_ok(&app, uri, &admin).await;
        for required in [
            "hx-trigger=\"every 5s\"",
            "data-live-time",
            "Pause Live Updates",
            "aria-pressed=\"false\"",
        ] {
            assert!(html.contains(required), "{uri} lacks {required}");
        }
    }
    let topology = get_ok(&app, "/ui/vpn-topology", &admin).await;
    assert!(topology.contains("not measured"));

    let live = get_ok(&app, "/ui/metrics/live", &admin).await;
    assert!(live.contains("No traffic data") && !live.contains("<progress"));
    assert!(get_ok(&app, "/ui/overview", &admin).await.contains("—"));
    state.metrics.observe_counters(&CounterSnapshot {
        accepted: u64::MAX / 2,
        ..CounterSnapshot::default()
    });
    let live = get_ok(&app, "/ui/metrics/live", &admin).await;
    assert!(live.contains("value=\"100\""));
}

#[tokio::test]
async fn search_requires_a_session_and_finds_each_entity_type() {
    let Console {
        state,
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    state.feeds.write().unwrap().push(ThreatFeedConfig {
        name: "spamhaus_drop".to_owned(),
        profile: "security_core".to_owned(),
        url: "https://example.invalid/drop.txt".to_owned(),
        format: detona_intel::FeedFormat::PlainIpCidr,
        direction: detona_intel::FeedDirection::Both,
        refresh_interval_secs: 3_600,
        action: Action::Drop,
        log: false,
        max_entries: 10,
    });
    let denied = send(&app, "GET", "/ui/search?q=lan", "", "").await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    for (query, expected) in [
        ("", "data-palette-item"),
        ("telnet", "data-jump=\"policy-row-10\""),
        ("dmz", "/ui/vpn-topology?node=zone-dmz"),
        ("filial", "node=ipsec-matriz-filial-sp"),
        ("spamhaus", "data-jump=\"feed-row-spamhaus_drop\""),
        ("zzz", "No matches"),
    ] {
        let html = get_ok(&app, &format!("/ui/search?q={query}"), &admin).await;
        assert!(html.contains(expected), "query {query:?} lacks {expected}");
    }
    let xss = get_ok(&app, "/ui/search?q=%3Cimg%3E", &admin).await;
    assert!(xss.contains("&lt;img&gt;") && !xss.contains("<img>"));
}

#[tokio::test]
async fn feeds_show_whether_they_are_enforced() {
    let Console {
        state,
        app,
        admin,
        dir: _dir,
        ..
    } = console();
    let catalog = include_str!("../../../configs/feeds.presets.toml");
    *state.feeds.write().unwrap() = detona_intel::FeedPresetsCatalog::from_toml_str(catalog)
        .unwrap()
        .threat_feeds;
    assert!(!get_ok(&app, "/ui/feeds", &admin).await.contains("Active"));
    state.metrics.set_feed(
        "spamhaus_drop",
        FeedStatus {
            entries: 1234,
            updated_unix: Some(1_798_640_000),
            error: None,
        },
    );
    let html = get_ok(&app, "/ui/feeds", &admin).await;
    assert!(html.contains("Active") && html.contains("1234 networks"));
}

#[test]
fn tls_is_mandatory_outside_loopback() {
    let dir = Dir::new();
    let cfg = web_ui(&dir.0);
    assert!(
        load_tls(&cfg, "127.0.0.1".parse().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        load_tls(&cfg, "10.250.0.1".parse().unwrap()),
        Err(WebError::TlsRequired { .. })
    ));
    std::fs::write(&cfg.tls_cert_path, "junk").unwrap();
    assert!(matches!(
        load_tls(&cfg, "127.0.0.1".parse().unwrap()),
        Err(WebError::Tls(_))
    ));
}

fn web_ui(dir: &Path) -> WebUiConfig {
    WebUiConfig {
        tls_cert_path: dir.join("ui.crt").display().to_string(),
        tls_key_path: dir.join("ui.key").display().to_string(),
        ..WebUiConfig::default()
    }
}

#[tokio::test]
async fn serves_https_while_another_client_stalls_the_handshake() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Console { dir, state, .. } = console();
    let cfg = web_ui(&dir.0);
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&cfg.tls_cert_path, pair.cert.pem()).unwrap();
    std::fs::write(&cfg.tls_key_path, pair.signing_key.serialize_pem()).unwrap();
    let tls = load_tls(&cfg, "127.0.0.1".parse().unwrap()).unwrap();
    assert!(tls.is_some());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, tls, state, async {
        let _ = stopped.await;
    }));

    let stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    stream
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
    assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 200"));

    drop(stalled);
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
