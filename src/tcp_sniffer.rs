use color_eyre::{Result, eyre::eyre};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

struct InterruptHandler {
    previous: libc::sighandler_t,
}

impl InterruptHandler {
    fn install() -> Result<Self> {
        INTERRUPTED.store(false, Ordering::Relaxed);
        // tcpdump receives the same terminal signal and exits, closing the pipe.
        let handler = handle_interrupt as *const () as libc::sighandler_t;
        let previous = unsafe { libc::signal(libc::SIGINT, handler) };
        if previous == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { previous })
    }
}

impl Drop for InterruptHandler {
    fn drop(&mut self) {
        unsafe {
            libc::signal(libc::SIGINT, self.previous);
        }
    }
}

/// Captures and prints complete tcpdump lines until Ctrl+C or a process error.
pub fn run_sniffer(interface: &str) -> Result<()> {
    let _interrupt_handler = InterruptHandler::install()?;
    if INTERRUPTED.load(Ordering::Relaxed) {
        return Ok(());
    }

    let mut child = Command::new("tcpdump")
        .args(["-l", "-i", interface])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| eyre!("failed to start tcpdump: {error}"))?;

    if INTERRUPTED.load(Ordering::Relaxed) {
        let _ = child.kill();
        let _ = child.wait();
        return Ok(());
    }

    let read_result = {
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(eyre!("failed to read tcpdump output"));
        };
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break Ok(()),
                Ok(_) => {
                    print!("{line}");
                    if let Err(error) = std::io::stdout().flush() {
                        break Err(error);
                    }
                }
                Err(error) => break Err(error),
            }
        }
    };

    if let Err(error) = read_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.into());
    }

    let status = child.wait()?;
    if INTERRUPTED.load(Ordering::Relaxed) {
        return Ok(());
    }
    if !status.success() {
        return Err(eyre!(
            "tcpdump exited with status {status}. Check that the interface exists and that your user has permission to capture packets. On Linux, tcpdump may need the CAP_NET_RAW and CAP_NET_ADMIN capabilities."
        ));
    }

    Ok(())
}
