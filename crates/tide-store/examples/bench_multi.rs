use std::time::Instant;

use tide_core::{Address, Message};
use tide_store::{Db, StoreOptions};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("bench-multi.tide");
    let db = Db::open(
        &path,
        StoreOptions::default()
            .with_data_lanes(8)
            .with_lane_capacity(64 * 1024 * 1024),
    )
    .expect("open");
    let accounts = ["alice", "bob", "carol", "dave"];
    let started = Instant::now();
    let count = 16_000;
    for index in 0..count {
        let account = accounts[index % accounts.len()];
        let body = format!("invoice {} payment terms and project update", index).repeat(20);
        db.append_message_blocking(Message {
            id: format!("m{index}"),
            account_id: account.into(),
            mailbox: "INBOX".into(),
            subject: format!("Invoice {index}"),
            body_text: body,
            from: vec![Address {
                email: "billing@example.com".into(),
                name: Some("Billing".into()),
            }],
            date: 1_700_000_000_000 + index as i64,
            size: 2048,
            ..Message::default()
        })
        .expect("append");
    }
    let elapsed = started.elapsed();
    println!(
        "multi-account messages={count} append={:?} ({:.0}/s)",
        elapsed,
        count as f64 / elapsed.as_secs_f64()
    );
}
