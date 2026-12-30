use std::sync::Arc;

use crossbeam_channel::{Sender, TrySendError, bounded};
use tide_store::Db;

use crate::virus_scan::{ScanOutcome, VirusScanner};

const SCAN_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_RESTORE_FOLDER: &str = "INBOX";

#[derive(Debug, Clone)]
pub struct ScanTask {
    pub message_id: String,
    pub account_id: String,
    #[allow(dead_code)]
    pub from_quarantine: bool,
    pub original_mailbox: Option<String>,
}

pub struct ScanQueue {
    tx: Sender<ScanTask>,
    quarantine_folder: String,
}

impl ScanQueue {
    pub fn start(
        db: Db,
        scanner: Arc<VirusScanner>,
        quarantine: String,
        infected: String,
    ) -> Arc<Self> {
        Self::start_with(
            db,
            scanner,
            quarantine,
            infected,
            DEFAULT_RESTORE_FOLDER,
            SCAN_QUEUE_CAPACITY,
        )
    }

    fn start_with(
        db: Db,
        scanner: Arc<VirusScanner>,
        quarantine: String,
        infected: String,
        restore_folder: &str,
        capacity: usize,
    ) -> Arc<Self> {
        let (tx, rx) = bounded::<ScanTask>(capacity);
        let initial = quarantine_tasks(&db, &quarantine);
        let worker_quarantine = quarantine.clone();
        let restore = restore_folder.to_string();
        std::thread::Builder::new()
            .name("tide-antivirus".into())
            .spawn(move || {
                for task in initial {
                    process(&db, &scanner, &infected, &worker_quarantine, &restore, task);
                }
                loop {
                    if crate::shutdown::is_shutdown_requested() {
                        break;
                    }
                    match rx.recv_timeout(std::time::Duration::from_millis(200)) {
                        Ok(task) => {
                            process(&db, &scanner, &infected, &worker_quarantine, &restore, task);
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("antivirus worker");
        Arc::new(Self {
            tx,
            quarantine_folder: quarantine,
        })
    }

    pub fn enqueue(&self, message_id: String, account_id: String, from_quarantine: bool) -> bool {
        self.enqueue_with(message_id, account_id, from_quarantine, None)
    }

    pub fn len(&self) -> usize {
        self.tx.len()
    }

    pub fn enqueue_from(
        &self,
        message_id: String,
        account_id: String,
        original_mailbox: impl Into<String>,
    ) -> bool {
        self.enqueue_with(message_id, account_id, false, Some(original_mailbox.into()))
    }

    fn enqueue_with(
        &self,
        message_id: String,
        account_id: String,
        from_quarantine: bool,
        original_mailbox: Option<String>,
    ) -> bool {
        let task = ScanTask {
            message_id,
            account_id,
            from_quarantine,
            original_mailbox,
        };
        match self.tx.try_send(task) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                eprintln!("antivirus: scan queue is full");
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    pub fn rescan_all(&self, db: &Db) -> usize {
        let mut queued = 0;
        for id in db.message_ids() {
            let message = match db.get_message(&id) {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(error) => {
                    eprintln!("antivirus: failed to read message {id}: {error}");
                    continue;
                }
            };
            let from_quarantine = message.mailbox == self.quarantine_folder;
            let enqueued = if from_quarantine {
                self.enqueue(id, message.account_id, true)
            } else {
                self.enqueue_from(id, message.account_id, message.mailbox)
            };
            if enqueued {
                queued += 1;
            }
        }
        queued
    }
}

fn quarantine_tasks(db: &Db, quarantine: &str) -> Vec<ScanTask> {
    db.message_ids()
        .into_iter()
        .filter_map(|id| match db.get_message(&id) {
            Ok(Some(message)) => (message.mailbox == quarantine).then_some(ScanTask {
                message_id: id,
                account_id: message.account_id,
                from_quarantine: true,
                original_mailbox: None,
            }),
            Ok(None) => None,
            Err(error) => {
                eprintln!("antivirus: failed to read message {id}: {error}");
                None
            }
        })
        .collect()
}

fn process(
    db: &Db,
    scanner: &VirusScanner,
    infected: &str,
    quarantine: &str,
    restore: &str,
    task: ScanTask,
) {
    let message = match db.render_message(&task.message_id) {
        Ok(Some(message)) => message,
        Ok(None) => return,
        Err(error) => {
            eprintln!("antivirus: failed to render {}: {error}", task.message_id);
            return;
        }
    };
    let current_mailbox = message.mailbox.clone();
    match scanner.scan_checked(&message.raw) {
        ScanOutcome::Clean => {
            if current_mailbox != quarantine {
                return;
            }
            let target = task.original_mailbox.as_deref().unwrap_or(restore);
            if let Err(error) = futures::executor::block_on(db.move_message(
                &task.message_id,
                &task.account_id,
                target,
            )) {
                eprintln!(
                    "antivirus: failed to move {} to {target}: {error}",
                    task.message_id
                );
            }
        }
        ScanOutcome::Infected(reason) => {
            eprintln!("antivirus: {} is infected: {reason}", task.message_id);
            if let Err(error) =
                futures::executor::block_on(db.ensure_default_folders(&task.account_id))
            {
                eprintln!(
                    "antivirus: failed to ensure folders for {}: {error}",
                    task.account_id
                );
            }
            if let Err(error) = futures::executor::block_on(db.move_message(
                &task.message_id,
                &task.account_id,
                infected,
            )) {
                eprintln!(
                    "antivirus: failed to move {} to {infected}: {error}",
                    task.message_id
                );
            }
        }
        ScanOutcome::Unavailable(reason) => {
            eprintln!(
                "antivirus: scanner unavailable for {}: {reason}",
                task.message_id
            );
            if current_mailbox != quarantine {
                if let Err(error) =
                    futures::executor::block_on(db.ensure_default_folders(&task.account_id))
                {
                    eprintln!(
                        "antivirus: failed to ensure folders for {}: {error}",
                        task.account_id
                    );
                }
                if let Err(error) = futures::executor::block_on(db.move_message(
                    &task.message_id,
                    &task.account_id,
                    quarantine,
                )) {
                    eprintln!(
                        "antivirus: failed to quarantine {}: {error}",
                        task.message_id
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tide_core::Message;
    use tide_store::StoreOptions;

    fn test_db() -> (tempfile::TempDir, Db) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mail.tide");
        let options = StoreOptions::default()
            .with_data_lanes(1)
            .with_lane_capacity(4 * 1024 * 1024);
        let db = Db::open(&path, options).unwrap();
        (directory, db)
    }

    fn message(id: &str, mailbox: &str) -> Message {
        Message {
            id: id.into(),
            account_id: "account".into(),
            mailbox: mailbox.into(),
            message_id: format!("<{id}@example.com>"),
            subject: "subject".into(),
            body_text: "body".into(),
            raw: b"From: sender@example.com\r\nTo: user@example.com\r\n\r\nbody".to_vec(),
            size: 8,
            ..Message::default()
        }
    }

    fn scanner(command: &str) -> VirusScanner {
        VirusScanner::new(crate::config::AntivirusSettings {
            enabled: true,
            async_scan: true,
            clamav_addr: None,
            command: Some(command.into()),
            quarantine_folder: "SpamBox".into(),
            infected_folder: "Virus".into(),
        })
    }

    fn task(id: &str, original: Option<&str>) -> ScanTask {
        ScanTask {
            message_id: id.into(),
            account_id: "account".into(),
            from_quarantine: true,
            original_mailbox: original.map(str::to_string),
        }
    }

    fn mailbox(db: &Db, id: &str) -> String {
        db.get_message(id).unwrap().unwrap().mailbox
    }

    #[test]
    fn quarantine_tasks_use_configured_folder() {
        let (_directory, db) = test_db();
        futures::executor::block_on(db.append_message_with_blobs(message("1", "SpamBox"))).unwrap();
        futures::executor::block_on(db.append_message_with_blobs(message("2", "Quarantine")))
            .unwrap();
        futures::executor::block_on(db.append_message_with_blobs(message("3", "INBOX"))).unwrap();
        let tasks = quarantine_tasks(&db, "SpamBox");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].message_id, "1");
        assert!(tasks[0].from_quarantine);
    }

    #[test]
    fn clean_scan_restores_quarantine_to_original_folder() {
        let (_directory, db) = test_db();
        futures::executor::block_on(db.append_message_with_blobs(message("1", "SpamBox"))).unwrap();
        process(
            &db,
            &scanner("true"),
            "Virus",
            "SpamBox",
            "INBOX",
            task("1", Some("Junk")),
        );
        assert_eq!(mailbox(&db, "1"), "Junk");
    }

    #[test]
    fn clean_scan_does_not_move_junk_to_inbox() {
        let (_directory, db) = test_db();
        futures::executor::block_on(db.append_message_with_blobs(message("1", "Junk"))).unwrap();
        process(
            &db,
            &scanner("true"),
            "Virus",
            "SpamBox",
            "INBOX",
            task("1", None),
        );
        assert_eq!(mailbox(&db, "1"), "Junk");
    }

    #[test]
    fn clean_scan_restores_quarantine_without_origin_to_inbox() {
        let (_directory, db) = test_db();
        futures::executor::block_on(db.append_message_with_blobs(message("1", "SpamBox"))).unwrap();
        process(
            &db,
            &scanner("true"),
            "Virus",
            "SpamBox",
            "INBOX",
            task("1", None),
        );
        assert_eq!(mailbox(&db, "1"), "INBOX");
    }

    #[test]
    fn infected_scan_moves_to_configured_infected_folder() {
        let (_directory, db) = test_db();
        futures::executor::block_on(db.append_message_with_blobs(message("1", "SpamBox"))).unwrap();
        process(
            &db,
            &scanner("echo FOUND"),
            "Virus",
            "SpamBox",
            "INBOX",
            task("1", None),
        );
        assert_eq!(mailbox(&db, "1"), "Virus");
    }

    #[test]
    fn unavailable_scanner_keeps_message_in_quarantine() {
        let (_directory, db) = test_db();
        futures::executor::block_on(db.append_message_with_blobs(message("1", "SpamBox"))).unwrap();
        process(
            &db,
            &scanner("/nonexistent/antivirus-scanner"),
            "Virus",
            "SpamBox",
            "INBOX",
            task("1", None),
        );
        assert_eq!(mailbox(&db, "1"), "SpamBox");
    }

    #[test]
    fn bounded_queue_rejects_when_full() {
        let (tx, _rx) = bounded::<ScanTask>(1);
        let queue = ScanQueue {
            tx,
            quarantine_folder: "SpamBox".into(),
        };
        assert!(queue.enqueue("1".into(), "account".into(), true));
        assert!(!queue.enqueue("2".into(), "account".into(), true));
    }

    #[test]
    fn disconnected_queue_rejects() {
        let (tx, rx) = bounded::<ScanTask>(1);
        drop(rx);
        let queue = ScanQueue {
            tx,
            quarantine_folder: "SpamBox".into(),
        };
        assert!(!queue.enqueue("1".into(), "account".into(), true));
    }
}
