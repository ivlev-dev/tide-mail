use std::time::Instant;

use tide_smtp::SmtpClient;

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn main() {
    let address = env("TIDE_SMTP", "127.0.0.1:2525");
    let recipient = env("TIDE_RECIPIENT", "alice@example.com");
    let messages = env("TIDE_MESSAGES", "1000").parse::<usize>().unwrap();
    let concurrency = env("TIDE_CONCURRENCY", "8").parse::<usize>().unwrap();
    let started = Instant::now();
    let mut handles = Vec::new();
    for thread in 0..concurrency {
        let address = address.clone();
        let recipient = recipient.clone();
        let per_thread = messages.div_ceil(concurrency);
        handles.push(std::thread::spawn(move || {
            let mut sent = 0usize;
            let mut errors = 0usize;
            let mut client = match SmtpClient::connect(address.as_str()) {
                Ok(client) => client,
                Err(_) => return (0, per_thread),
            };
            if client.read_reply().is_err() || client.ehlo("load.local").is_err() {
                return (0, per_thread);
            }
            for index in 0..per_thread {
                let id = thread * per_thread + index;
                let raw = format!(
                    "From: load@example.com\r\nTo: {recipient}\r\nSubject: Load {id}\r\nDate: Tue, 25 Nov 2025 12:00:00 +0000\r\nMessage-ID: <load-{id}@example.com>\r\n\r\nLoad body {id}\r\n"
                );
                match client.send_message(
                    "load@example.com",
                    std::slice::from_ref(&recipient),
                    raw.as_bytes(),
                ) {
                    Ok(_) => sent += 1,
                    Err(_) => errors += 1,
                }
            }
            let _ = client.quit();
            (sent, errors)
        }));
    }
    let mut sent = 0usize;
    let mut errors = 0usize;
    for handle in handles {
        let (thread_sent, thread_errors) = handle.join().unwrap();
        sent += thread_sent;
        errors += thread_errors;
    }
    let elapsed = started.elapsed();
    println!(
        "smtp messages={messages} sent={sent} errors={errors} elapsed={:?} rate={:.0}/s",
        elapsed,
        sent as f64 / elapsed.as_secs_f64()
    );
}
