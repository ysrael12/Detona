//! Signal handling for commands that must finish cleanly.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_: i32) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

pub(crate) fn stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::Relaxed)
}

/// While alive, turns `SIGINT` and `SIGTERM` into [`stop_requested`] and ignores `SIGHUP`, which
/// arrives when an SSH session drops and must not cancel an automatic rollback.
pub(crate) struct StopSignals {
    previous: [(i32, usize); 3],
}

impl StopSignals {
    pub(crate) fn install() -> io::Result<Self> {
        STOP_REQUESTED.store(false, Ordering::Relaxed);
        let stop = request_stop as *const () as usize;
        Ok(Self {
            previous: [
                replace(libc::SIGINT, stop)?,
                replace(libc::SIGTERM, stop)?,
                replace(libc::SIGHUP, libc::SIG_IGN)?,
            ],
        })
    }
}

impl Drop for StopSignals {
    fn drop(&mut self) {
        for (signal, handler) in self.previous {
            let _ = replace(signal, handler);
        }
    }
}

fn replace(signal: i32, handler: usize) -> io::Result<(i32, usize)> {
    // SAFETY: `handler` is `SIG_IGN`, a value previously returned by `signal`, or `request_stop`,
    // which only stores to an atomic and is therefore async-signal-safe.
    let previous = unsafe { libc::signal(signal, handler) };
    if previous == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok((signal, previous))
}
