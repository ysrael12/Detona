//! Fixed-window limit on login attempts per client address.

use dashmap::DashMap;
use std::net::IpAddr;

const WINDOW_SECS: u64 = 60;
const MAX_ATTEMPTS: u32 = 30;

#[derive(Debug, Default)]
pub(crate) struct LoginThrottle {
    windows: DashMap<IpAddr, (u64, u32)>,
}

impl LoginThrottle {
    /// Counts one attempt from `ip`. Returns `false` once the current window is exhausted.
    pub(crate) fn allow(&self, ip: IpAddr, now_unix: u64) -> bool {
        let mut window = self.windows.entry(ip).or_insert((now_unix, 0));
        if now_unix.saturating_sub(window.0) >= WINDOW_SECS {
            *window = (now_unix, 0);
        }
        window.1 = window.1.saturating_add(1);
        window.1 <= MAX_ATTEMPTS
    }

    pub(crate) fn sweep(&self, now_unix: u64) {
        self.windows
            .retain(|_, (start, _)| now_unix.saturating_sub(*start) < WINDOW_SECS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_each_address_and_recovers_after_the_window() {
        let throttle = LoginThrottle::default();
        let [a, b]: [IpAddr; 2] = ["10.0.0.1", "10.0.0.2"].map(|ip| ip.parse().unwrap());
        assert!((0..MAX_ATTEMPTS).all(|_| throttle.allow(a, 100)));
        assert!(!throttle.allow(a, 100));
        assert!(throttle.allow(b, 100));
        assert!(throttle.allow(a, 160));
        throttle.sweep(1_000);
        assert!(throttle.windows.is_empty());
    }
}
