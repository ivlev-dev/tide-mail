use std::sync::Arc;
use std::time::{Duration, Instant};

use silent_protocol::SilentProto;
use tide_proto::{AuthRequest, AuthResponse, ListRequest, SearchRequest};

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn percentile(values: &[u64], percentile: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let index = ((values.len() as f64 - 1.0) * percentile).round() as usize;
    values[index]
}

fn main() {
    let base = env("TIDE_URL", "http://127.0.0.1:8080");
    let account = env("TIDE_ACCOUNT", "alice@example.com");
    let password = env("TIDE_PASSWORD", "secret");
    let mode = env("TIDE_MODE", "list");
    let requests = env("TIDE_REQUESTS", "2000").parse::<usize>().unwrap();
    let concurrency = env("TIDE_CONCURRENCY", "16").parse::<usize>().unwrap();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let login = AuthRequest {
        account_id: account.clone(),
        password,
        device_id: "load".into(),
        device_name: "load".into(),
    }
    .encode()
    .unwrap();
    let response = client
        .post(format!("{base}/v1/auth/login"))
        .header("Content-Type", "application/silent")
        .body(login)
        .send()
        .unwrap();
    assert!(response.status().is_success(), "login failed");
    let auth = AuthResponse::decode(&response.bytes().unwrap()).unwrap();
    let token = Arc::new(auth.token);
    let started = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..concurrency {
        let base = base.clone();
        let account = account.clone();
        let mode = mode.clone();
        let token = Arc::clone(&token);
        let per_thread = requests.div_ceil(concurrency);
        handles.push(std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap();
            let mut latencies = Vec::with_capacity(per_thread);
            let mut errors = 0usize;
            for _ in 0..per_thread {
                let body = if mode == "search" {
                    SearchRequest {
                        account_id: account.clone(),
                        query: "invoice".into(),
                        subject: None,
                        body: None,
                        from: None,
                        mailbox: None,
                        include_deleted: false,
                        limit: 50,
                        offset: 0,
                    }
                    .encode()
                    .unwrap()
                } else {
                    ListRequest {
                        account_id: account.clone(),
                        mailbox: Some("INBOX".into()),
                        limit: 50,
                        offset: 0,
                        unread_only: false,
                        include_deleted: false,
                    }
                    .encode()
                    .unwrap()
                };
                let path = if mode == "search" {
                    "/v1/search"
                } else {
                    "/v1/messages/list"
                };
                let request = Instant::now();
                let result = client
                    .post(format!("{base}{path}"))
                    .header("Authorization", format!("Bearer {}", token.as_str()))
                    .header("Content-Type", "application/silent")
                    .body(body)
                    .send();
                match result {
                    Ok(response) if response.status().is_success() => {
                        latencies.push(request.elapsed().as_micros() as u64);
                    }
                    _ => errors += 1,
                }
            }
            (latencies, errors)
        }));
    }
    let mut latencies = Vec::with_capacity(requests);
    let mut errors = 0usize;
    for handle in handles {
        let (mut values, thread_errors) = handle.join().unwrap();
        latencies.append(&mut values);
        errors += thread_errors;
    }
    latencies.sort_unstable();
    let elapsed = started.elapsed();
    println!(
        "mode={mode} requests={} ok={} errors={} elapsed={:?} rps={:.0}",
        requests,
        latencies.len(),
        errors,
        elapsed,
        latencies.len() as f64 / elapsed.as_secs_f64()
    );
    println!(
        "p50={}us p95={}us p99={}us max={}us",
        percentile(&latencies, 0.50),
        percentile(&latencies, 0.95),
        percentile(&latencies, 0.99),
        latencies.last().copied().unwrap_or(0)
    );
}
