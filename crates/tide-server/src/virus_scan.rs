use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::config::AntivirusSettings;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Clean,
    Infected(String),
    Unavailable(String),
}

impl ScanOutcome {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean)
    }
}

pub struct VirusScanner {
    settings: AntivirusSettings,
}

impl VirusScanner {
    pub fn new(settings: AntivirusSettings) -> Self {
        Self { settings }
    }

    #[allow(dead_code)]
    pub fn scan(&self, raw: &[u8]) -> Result<(), String> {
        match self.scan_checked(raw) {
            ScanOutcome::Clean => Ok(()),
            ScanOutcome::Infected(reason) => Err(format!("infected: {reason}")),
            ScanOutcome::Unavailable(reason) => Err(format!("unavailable: {reason}")),
        }
    }

    pub fn scan_checked(&self, raw: &[u8]) -> ScanOutcome {
        if !self.settings.enabled {
            return ScanOutcome::Clean;
        }
        let mut outcome = ScanOutcome::Clean;
        if let Some(address) = &self.settings.clamav_addr {
            match scan_clamav(address, raw) {
                ScanOutcome::Clean => {}
                ScanOutcome::Infected(reason) => return ScanOutcome::Infected(reason),
                ScanOutcome::Unavailable(reason) => outcome = ScanOutcome::Unavailable(reason),
            }
        }
        if let Some(command) = &self.settings.command {
            match scan_command(command, raw) {
                ScanOutcome::Clean => {}
                ScanOutcome::Infected(reason) => return ScanOutcome::Infected(reason),
                ScanOutcome::Unavailable(reason) => {
                    if outcome.is_clean() {
                        outcome = ScanOutcome::Unavailable(reason);
                    }
                }
            }
        }
        outcome
    }
}

fn scan_clamav(address: &str, raw: &[u8]) -> ScanOutcome {
    let mut stream = match TcpStream::connect(address) {
        Ok(stream) => stream,
        Err(error) => return ScanOutcome::Unavailable(error.to_string()),
    };
    if let Err(error) = stream.set_read_timeout(Some(Duration::from_secs(30))) {
        return ScanOutcome::Unavailable(error.to_string());
    }
    if let Err(error) = stream.set_write_timeout(Some(Duration::from_secs(30))) {
        return ScanOutcome::Unavailable(error.to_string());
    }
    if let Err(error) = stream.write_all(b"zINSTREAM\0") {
        return ScanOutcome::Unavailable(error.to_string());
    }
    for chunk in raw.chunks(64 * 1024) {
        let Ok(length) = u32::try_from(chunk.len()) else {
            return ScanOutcome::Unavailable("chunk too large".into());
        };
        if let Err(error) = stream.write_all(&length.to_be_bytes()) {
            return ScanOutcome::Unavailable(error.to_string());
        }
        if let Err(error) = stream.write_all(chunk) {
            return ScanOutcome::Unavailable(error.to_string());
        }
    }
    if let Err(error) = stream.write_all(&0u32.to_be_bytes()) {
        return ScanOutcome::Unavailable(error.to_string());
    }
    let mut response = String::new();
    if let Err(error) = stream.read_to_string(&mut response) {
        return ScanOutcome::Unavailable(error.to_string());
    }
    if response.contains("FOUND") {
        return ScanOutcome::Infected(response.trim().to_string());
    }
    if response.contains("OK") {
        ScanOutcome::Clean
    } else {
        ScanOutcome::Unavailable(format!("unexpected clamav response: {}", response.trim()))
    }
}

fn scan_command(command: &str, raw: &[u8]) -> ScanOutcome {
    let mut parts = command.split_whitespace();
    let Some(program) = parts.next() else {
        return ScanOutcome::Unavailable("empty antivirus command".into());
    };
    let mut child = match Command::new(program)
        .args(parts)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return ScanOutcome::Unavailable(error.to_string()),
    };
    let input = child.stdin.take().map(|mut stdin| {
        let data = raw.to_vec();
        std::thread::spawn(move || stdin.write_all(&data).map_err(|error| error.to_string()))
    });
    let output = match wait_with_timeout(child, COMMAND_TIMEOUT) {
        Ok(output) => output,
        Err(error) => return ScanOutcome::Unavailable(error),
    };
    let input_error = input
        .and_then(|handle| handle.join().ok())
        .and_then(Result::err);
    let text = String::from_utf8_lossy(&output.stdout);
    if text.contains("FOUND") {
        return ScanOutcome::Infected(text.trim().to_string());
    }
    if let Some(error) = input_error {
        return ScanOutcome::Unavailable(error);
    }
    if output.status.success() {
        ScanOutcome::Clean
    } else {
        ScanOutcome::Unavailable(format!(
            "scanner exited with {}: {}",
            output.status,
            text.trim()
        ))
    }
}

pub(crate) fn wait_with_timeout(mut child: Child, timeout: Duration) -> Result<Output, String> {
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut data = Vec::new();
        if let Some(stream) = stdout.as_mut() {
            let _ = stream.read_to_end(&mut data);
        }
        data
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = reader.join().unwrap_or_default();
                return Ok(Output {
                    status,
                    stdout,
                    stderr: Vec::new(),
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("command timed out".into());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(command: Option<&str>, clamav_addr: Option<&str>) -> AntivirusSettings {
        AntivirusSettings {
            enabled: true,
            async_scan: false,
            clamav_addr: clamav_addr.map(str::to_string),
            command: command.map(str::to_string),
            quarantine_folder: "Quarantine".into(),
            infected_folder: "Virus".into(),
        }
    }

    #[test]
    fn disabled_scanner_is_noop() {
        let scanner = VirusScanner::new(AntivirusSettings::default());
        assert!(scanner.scan(b"data").is_ok());
        assert_eq!(scanner.scan_checked(b"data"), ScanOutcome::Clean);
    }

    #[test]
    fn clean_command_reports_clean() {
        let scanner = VirusScanner::new(settings(Some("cat"), None));
        assert_eq!(scanner.scan_checked(b"data"), ScanOutcome::Clean);
        assert!(scanner.scan(b"data").is_ok());
    }

    #[test]
    fn found_marker_reports_infected() {
        let scanner = VirusScanner::new(settings(Some("cat"), None));
        assert!(matches!(
            scanner.scan_checked(b"FOUND"),
            ScanOutcome::Infected(_)
        ));
        let error = scanner.scan(b"FOUND").unwrap_err();
        assert!(error.starts_with("infected:"));
    }

    #[test]
    fn failing_command_reports_unavailable() {
        let scanner = VirusScanner::new(settings(Some("false"), None));
        assert!(matches!(
            scanner.scan_checked(b"data"),
            ScanOutcome::Unavailable(_)
        ));
        let error = scanner.scan(b"data").unwrap_err();
        assert!(error.starts_with("unavailable:"));
    }

    #[test]
    fn missing_command_reports_unavailable() {
        let scanner = VirusScanner::new(settings(Some("/nonexistent/antivirus-scanner"), None));
        assert!(matches!(
            scanner.scan_checked(b"data"),
            ScanOutcome::Unavailable(_)
        ));
    }

    #[test]
    fn unavailable_clamav_is_not_infection() {
        let scanner = VirusScanner::new(settings(None, Some("not-a-valid-address")));
        let outcome = scanner.scan_checked(b"data");
        assert!(matches!(outcome, ScanOutcome::Unavailable(_)));
    }

    #[test]
    fn command_timeout_kills_process() {
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let started = Instant::now();
        let result = wait_with_timeout(child, Duration::from_millis(200));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn command_output_is_collected() {
        let child = Command::new("echo")
            .arg("ok")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = wait_with_timeout(child, Duration::from_secs(5)).unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ok");
    }
}
