use std::time::Instant;

use tide_core::{Address, Message};
use tide_store::{Db, StoreOptions};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn message(index: usize, account: &str) -> Message {
    Message {
        id: format!("{account}-{index}"),
        account_id: account.into(),
        mailbox: "INBOX".into(),
        subject: format!("Invoice {index}"),
        body_text: format!("invoice {} payment terms and project update", index).repeat(20),
        from: vec![Address {
            email: "billing@example.com".into(),
            name: Some("Billing".into()),
        }],
        date: 1_700_000_000_000 + index as i64,
        size: 2048,
        ..Message::default()
    }
}

fn main() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("bench-multi-concurrent.tide");
    let db = Db::open(
        &path,
        StoreOptions::default()
            .with_data_lanes(8)
            .with_lane_capacity(64 * 1024 * 1024),
    )
    .expect("open");
    let accounts = [
        "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
    ];
    let per_thread = 2_000;
    let started = Instant::now();
    let handles = accounts
        .iter()
        .map(|account| {
            let db = db.clone();
            let account = account.to_string();
            std::thread::spawn(move || {
                for index in 0..per_thread {
                    db.append_message_blocking(message(index, &account))
                        .expect("append");
                }
            })
        })
        .collect::<Vec<_>>();
    for handle in handles {
        handle.join().expect("thread");
    }
    let elapsed = started.elapsed();
    let count = per_thread * accounts.len();
    println!(
        "multi-account concurrent messages={count} append={:?} ({:.0}/s)",
        elapsed,
        count as f64 / elapsed.as_secs_f64()
    );
}
