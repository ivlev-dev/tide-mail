use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_signal: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() -> Result<(), String> {
    let handler = handle_signal as *const () as libc::sighandler_t;
    let term = unsafe { libc::signal(libc::SIGTERM, handler) };
    if term == libc::SIG_ERR {
        return Err("cannot install SIGTERM handler".into());
    }
    let int = unsafe { libc::signal(libc::SIGINT, handler) };
    if int == libc::SIG_ERR {
        return Err("cannot install SIGINT handler".into());
    }
    Ok(())
}

pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

pub fn interrupted_sleep(duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if is_shutdown_requested() {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline - now;
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_signal_handlers() {
        assert!(install_signal_handlers().is_ok());
    }
}
