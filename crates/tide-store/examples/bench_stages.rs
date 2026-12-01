use std::time::Instant;

use silent_protocol::SilentProto;
use tide_core::{Address, Message};
use tide_store::{Db, StoreOptions};

fn message(index: usize) -> Message {
    Message {
        id: format!("m{index}"),
        account_id: "alice@example.com".into(),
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
    let count = 5000;
    let messages: Vec<_> = (0..count).map(message).collect();
    let started = Instant::now();
    let mut bytes = 0;
    for message in &messages {
        bytes += message.encode().unwrap().len();
    }
    println!("encode {:?} {} bytes", started.elapsed(), bytes);

    let dir1 = tempfile::tempdir().unwrap();
    let db = Db::open(
        dir1.path().join("fast.tide"),
        StoreOptions::default()
            .with_data_lanes(8)
            .with_lane_capacity(64 * 1024 * 1024),
    )
    .unwrap();
    let started = Instant::now();
    for message in messages.clone() {
        futures::executor::block_on(db.append_message_fast(message)).unwrap();
    }
    println!("append_fast {:?}", started.elapsed());

    let dir2 = tempfile::tempdir().unwrap();
    let db = Db::open(
        dir2.path().join("wait.tide"),
        StoreOptions::default()
            .with_data_lanes(8)
            .with_lane_capacity(64 * 1024 * 1024),
    )
    .unwrap();
    let started = Instant::now();
    for message in messages {
        db.append_message_blocking(message).unwrap();
    }
    println!("append_wait {:?}", started.elapsed());
}
