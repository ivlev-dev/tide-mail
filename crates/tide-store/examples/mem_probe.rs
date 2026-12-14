use std::time::Instant;

use tide_core::{Address, Message};
use tide_store::{Db, SearchQuery, StoreOptions};

fn rss() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mut current = 0;
    let mut peak = 0;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            current = value
                .trim()
                .trim_end_matches(" kB")
                .parse::<u64>()
                .unwrap_or(0);
        }
        if let Some(value) = line.strip_prefix("VmHWM:") {
            peak = value
                .trim()
                .trim_end_matches(" kB")
                .parse::<u64>()
                .unwrap_or(0);
        }
    }
    (current, peak)
}

fn message(index: usize) -> Message {
    Message {
        id: format!("m{index}"),
        account_id: "alice@example.com".into(),
        mailbox: "INBOX".into(),
        subject: format!("Invoice {index}"),
        body_text: format!("invoice {} payment terms and project update", index).repeat(50),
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
    let count = std::env::var("COUNT")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(20_000);
    let custom_path = std::env::var("TIDE_MEM_PATH").ok();
    let directory = custom_path.is_none().then(|| tempfile::tempdir().unwrap());
    let path = custom_path.map_or_else(
        || directory.as_ref().unwrap().path().join("mem.tide"),
        std::path::PathBuf::from,
    );
    let db = Db::open(
        &path,
        StoreOptions::default()
            .with_data_lanes(8)
            .with_lane_capacity(256 * 1024 * 1024),
    )
    .unwrap();
    println!("db={} start rss={:?}", path.display(), rss());
    let started = Instant::now();
    for index in 0..count {
        futures::executor::block_on(db.append_message_fast(message(index))).unwrap();
    }
    println!(
        "append count={count} elapsed={:?} rss={:?} index={}",
        started.elapsed(),
        rss(),
        db.index_size()
    );
    let started = Instant::now();
    futures::executor::block_on(db.flush()).unwrap();
    println!("flush elapsed={:?} rss={:?}", started.elapsed(), rss());
    let started = Instant::now();
    let hits = db
        .search(
            &SearchQuery::new()
                .account("alice@example.com")
                .text("invoice")
                .limit(50),
        )
        .len();
    println!(
        "search elapsed={:?} hits={hits} rss={:?}",
        started.elapsed(),
        rss()
    );
    let started = Instant::now();
    let mut list_hits = 0;
    for _ in 0..100 {
        list_hits += db
            .search(
                &SearchQuery::new()
                    .account("alice@example.com")
                    .mailbox("INBOX")
                    .limit(50),
            )
            .len();
    }
    println!(
        "list100 elapsed={:?} hits={list_hits} rss={:?}",
        started.elapsed(),
        rss()
    );
    let started = Instant::now();
    let stats = db.account_stats("alice@example.com");
    println!(
        "stats elapsed={:?} total={} rss={:?}",
        started.elapsed(),
        stats.total,
        rss()
    );
    drop(db);
    println!("after drop rss={:?}", rss());
}
