//! Downloads IP threat feeds and loads them into the kernel sets (Spec 08).

use crate::{DaemonSupervisor, pause};
use detona_core::{Action, FirewallConfig, IpMatch};
use detona_intel::{
    CompiledIpFeed, FeedDirection, FeedFormat, FeedGuardrails, ThreatFeedConfig, parse_ip_cidr_feed,
};
use detona_obs::{FeedStatus, write_atomic};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use ureq::tls::{TlsConfig, TlsProvider};

const CHECK_INTERVAL: Duration = Duration::from_secs(30);
const MIN_REFRESH_SECS: u64 = 300;
/// Wait before retrying a failed download, so an outage does not hammer the provider.
const RETRY_SECS: u64 = 900;

/// Which feeds to enforce, and where downloads are kept.
#[derive(Debug, Clone)]
pub struct FeedsConfig {
    pub feeds: Vec<ThreatFeedConfig>,
    pub guardrails: FeedGuardrails,
    /// Last good copy of each feed, loaded at startup so a reboot without internet stays protected.
    pub cache_dir: PathBuf,
}

/// Explains why `feed` cannot be enforced, if so.
fn unsupported(feed: &ThreatFeedConfig) -> Option<&'static str> {
    if feed.format != FeedFormat::PlainIpCidr {
        return Some("domain and JA3 feeds are not enforced yet");
    }
    if feed.action != Action::Drop {
        return Some("only feeds with action drop are enforced");
    }
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    (!feed.name.chars().all(safe) || feed.name.is_empty())
        .then_some("the name may only use letters, digits, - and _")
}

struct Loaded {
    direction: FeedDirection,
    raw: String,
    downloaded: u64,
}

struct FeedLoader {
    cfg: FeedsConfig,
    agent: ureq::Agent,
    loaded: BTreeMap<String, Loaded>,
    retry_at: BTreeMap<String, u64>,
    errors: BTreeMap<String, String>,
    /// Networks that must stay reachable when the sets were last written.
    protected: Vec<IpMatch>,
    synced: bool,
}

pub(crate) async fn run(
    cfg: FeedsConfig,
    sup: Arc<DaemonSupervisor>,
    stop: watch::Receiver<bool>,
) -> (&'static str, Result<(), String>) {
    let mut loader = FeedLoader::new(cfg, &sup);
    let mut first = true;
    loop {
        let state = Arc::clone(&sup.state);
        let step = tokio::task::spawn_blocking(move || {
            if first {
                // Cached feeds protect immediately, before any slow download.
                loader.load_cache();
                loader.sync(&state);
            }
            let changed = loader.refresh_due(now_unix());
            if changed || !loader.synced || loader.protected != loader.protected_by(&state.active())
            {
                loader.sync(&state);
            }
            loader
        });
        // Downloads can take minutes; shutdown must not wait for them.
        loader = tokio::select! {
            () = crate::stop_signal(stop.clone()) => return ("threat feed", Ok(())),
            done = step => match done {
                Ok(loader) => loader,
                Err(err) => return ("threat feed", Err(err.to_string())),
            },
        };
        first = false;
        if !pause(&stop, CHECK_INTERVAL).await {
            return ("threat feed", Ok(()));
        }
    }
}

impl FeedLoader {
    fn new(mut cfg: FeedsConfig, sup: &DaemonSupervisor) -> Self {
        cfg.feeds.retain(|feed| {
            let reason = unsupported(feed);
            if let Some(reason) = reason {
                let status = FeedStatus {
                    error: Some(reason.to_owned()),
                    ..FeedStatus::default()
                };
                sup.state.metrics.set_feed(&feed.name, status);
            }
            reason.is_none()
        });
        let agent = agent(Duration::from_secs(cfg.guardrails.http_timeout_secs));
        Self {
            cfg,
            agent,
            loaded: BTreeMap::new(),
            retry_at: BTreeMap::new(),
            errors: BTreeMap::new(),
            protected: Vec::new(),
            synced: false,
        }
    }

    fn cache_path(&self, name: &str) -> PathBuf {
        self.cfg.cache_dir.join(format!("{name}.txt"))
    }

    fn load_cache(&mut self) {
        for feed in &self.cfg.feeds {
            let path = self.cache_path(&feed.name);
            if let Some((raw, downloaded)) = read_cache(&path)
                && self.parse(feed, &raw).is_ok()
            {
                let direction = feed.direction;
                self.loaded.insert(
                    feed.name.clone(),
                    Loaded {
                        direction,
                        raw,
                        downloaded,
                    },
                );
            }
        }
    }

    /// Downloads every feed whose refresh time has come. Returns `true` if any changed.
    fn refresh_due(&mut self, now: u64) -> bool {
        let due: Vec<ThreatFeedConfig> = self
            .cfg
            .feeds
            .iter()
            .filter(|feed| {
                let refresh = feed.refresh_interval_secs.max(MIN_REFRESH_SECS);
                let fresh = self
                    .loaded
                    .get(&feed.name)
                    .is_some_and(|l| now < l.downloaded.saturating_add(refresh));
                !fresh && self.retry_at.get(&feed.name).is_none_or(|at| now >= *at)
            })
            .cloned()
            .collect();
        for feed in &due {
            match self.download(feed) {
                Ok(raw) => {
                    self.retry_at.remove(&feed.name);
                    self.errors.remove(&feed.name);
                    if let Err(err) =
                        write_atomic(&self.cache_path(&feed.name), raw.as_bytes(), 0o640)
                    {
                        eprintln!("detonad: cannot cache threat feed `{}`: {err}", feed.name);
                    }
                    self.loaded.insert(
                        feed.name.clone(),
                        Loaded {
                            direction: feed.direction,
                            raw,
                            downloaded: now,
                        },
                    );
                }
                Err(err) => {
                    // The previous copy stays enforced.
                    eprintln!(
                        "detonad: threat feed `{}` was not updated: {err}",
                        feed.name
                    );
                    self.retry_at.insert(feed.name.clone(), now + RETRY_SECS);
                    self.errors.insert(feed.name.clone(), err);
                }
            }
        }
        !due.is_empty()
    }

    fn download(&self, feed: &ThreatFeedConfig) -> Result<String, String> {
        let limit = u64::from(self.cfg.guardrails.max_download_mb) * 1024 * 1024;
        let raw = self
            .agent
            .get(&feed.url)
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .with_config()
            .limit(limit)
            .lossy_utf8(true)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        let parsed = self.parse(feed, &raw)?;
        // An error page served with status 200 must not wipe the protection.
        if parsed.ipv4_cidrs.is_empty() && parsed.ipv6_cidrs.is_empty() {
            return Err("the download contains no usable network".to_owned());
        }
        Ok(raw)
    }

    fn parse(&self, feed: &ThreatFeedConfig, raw: &str) -> Result<CompiledIpFeed, String> {
        parse_ip_cidr_feed(&feed.name, raw, feed.max_entries, &self.protected)
            .map_err(|e| e.to_string())
    }

    /// Networks a feed may never block: the catalog's guardrails plus peers this firewall needs.
    fn protected_by(&self, cfg: &FirewallConfig) -> Vec<IpMatch> {
        let ipsec = cfg
            .vpn
            .ipsec
            .iter()
            .filter_map(|t| t.remote_gateway.parse::<IpAddr>().ok());
        let gateways = cfg
            .routing
            .gateways
            .iter()
            .flat_map(|g| g.sla.targets.iter().copied().chain([g.gateway_ip]));
        let mut protected = self.cfg.guardrails.always_exclude.clone();
        protected.extend(ipsec.chain(gateways).map(IpMatch::from_addr));
        protected
    }

    /// Rewrites the kernel sets from every loaded feed and publishes each feed's status.
    fn sync(&mut self, state: &detona_web::WebState) {
        self.protected = self.protected_by(&state.active());
        let mut sets: BTreeMap<&str, Vec<IpNet>> =
            ["threat_v4", "threat_v6", "threat_out_v4", "threat_out_v6"]
                .map(|name| (name, Vec::new()))
                .into();
        let mut counts = BTreeMap::new();
        for feed in &self.cfg.feeds {
            let Some(loaded) = self.loaded.get(&feed.name) else {
                continue;
            };
            let Ok(parsed) = self.parse(feed, &loaded.raw) else {
                continue;
            };
            let v4: Vec<IpNet> = parsed.ipv4_cidrs.into_iter().map(IpNet::V4).collect();
            let v6: Vec<IpNet> = parsed.ipv6_cidrs.into_iter().map(IpNet::V6).collect();
            counts.insert(feed.name.as_str(), v4.len() + v6.len());
            for (skip, set_v4, set_v6) in [
                (FeedDirection::OutboundOnly, "threat_v4", "threat_v6"),
                (FeedDirection::InboundOnly, "threat_out_v4", "threat_out_v6"),
            ] {
                if loaded.direction != skip {
                    sets.entry(set_v4).or_default().extend(&v4);
                    sets.entry(set_v6).or_default().extend(&v6);
                }
            }
        }
        let written = state.control.with_backend(|backend| {
            sets.iter()
                .try_for_each(|(name, nets)| backend.sync_dynamic_set(name, nets))
        });
        self.synced = written.is_ok();
        if let Err(err) = &written {
            eprintln!("detonad: cannot load threat feeds into the kernel, will retry: {err}");
        }

        for feed in &self.cfg.feeds {
            let loaded = self.loaded.get(&feed.name);
            state.metrics.set_feed(
                &feed.name,
                FeedStatus {
                    entries: if self.synced {
                        counts.get(feed.name.as_str()).copied().unwrap_or(0)
                    } else {
                        0
                    },
                    updated_unix: loaded.map(|l| l.downloaded),
                    error: match &written {
                        Err(err) => Some(err.to_string()),
                        Ok(()) => self.errors.get(&feed.name).cloned().or_else(|| {
                            loaded.is_none().then(|| "Waiting for download".to_owned())
                        }),
                    },
                },
            );
        }
    }
}

/// HTTPS-only client that identifies itself generically, so providers learn nothing about the host.
fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(timeout))
        .user_agent("detona")
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .build(),
        )
        .build()
        .new_agent()
}

/// Returns a cached feed and when it was downloaded, taken from the file's modification time.
fn read_cache(path: &Path) -> Option<(String, u64)> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let raw = std::fs::read_to_string(path).ok()?;
    Some((raw, modified.duration_since(UNIX_EPOCH).ok()?.as_secs()))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Loads the cache and syncs it once, without any network access.
    pub(crate) fn sync_from_cache(cfg: FeedsConfig, sup: &DaemonSupervisor) {
        let mut loader = FeedLoader::new(cfg, sup);
        loader.load_cache();
        loader.sync(&sup.state);
    }

    pub(crate) fn try_download(url: &str) -> Result<(), String> {
        agent(Duration::from_secs(2))
            .get(url)
            .call()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
