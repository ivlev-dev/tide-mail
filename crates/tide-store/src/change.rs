use serde::{Deserialize, Serialize};
use tide_core::{Address, Message};

use crate::index::Doc;

pub mod kind {
    pub const UPSERT: u32 = 1;
    pub const DELETE: u32 = 2;
    pub const FLAGS: u32 = 3;
    pub const MOVE: u32 = 4;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEntry {
    pub seq: u64,
    pub kind: u32,
    pub message_id: String,
    pub account_id: String,
    pub mailbox: String,
    pub thread_id: String,
    pub message_id_header: String,
    pub subject: String,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub date: i64,
    pub flags: u64,
    pub size: u64,
    pub snippet: String,
    pub deleted: bool,
}

impl ChangeEntry {
    pub fn from_doc(seq: u64, kind: u32, doc: &Doc) -> Self {
        Self {
            seq,
            kind,
            message_id: doc.id.clone(),
            account_id: doc.account_id.clone(),
            mailbox: doc.mailbox.clone(),
            thread_id: doc.thread_id.clone(),
            message_id_header: doc.message_id_header.clone(),
            subject: doc.subject.clone(),
            from: doc.from_addresses.clone(),
            to: doc.to_addresses.clone(),
            cc: doc.cc_addresses.clone(),
            date: doc.date,
            flags: doc.flags,
            size: doc.size,
            snippet: doc.snippet.clone(),
            deleted: kind == kind::DELETE,
        }
    }

    pub fn from_meta(seq: u64, kind: u32, meta: &crate::index::DocMeta) -> Self {
        Self {
            seq,
            kind,
            message_id: meta.id.clone(),
            account_id: meta.account_id.clone(),
            mailbox: meta.mailbox.clone(),
            thread_id: String::new(),
            message_id_header: String::new(),
            subject: String::new(),
            from: Vec::new(),
            to: Vec::new(),
            cc: Vec::new(),
            date: meta.date,
            flags: meta.flags,
            size: meta.size,
            snippet: String::new(),
            deleted: kind == kind::DELETE,
        }
    }

    pub fn from_message(seq: u64, message: &Message) -> Self {
        Self {
            seq,
            kind: kind::UPSERT,
            message_id: message.id.clone(),
            account_id: message.account_id.clone(),
            mailbox: message.mailbox.clone(),
            thread_id: String::new(),
            message_id_header: String::new(),
            subject: String::new(),
            from: Vec::new(),
            to: Vec::new(),
            cc: Vec::new(),
            date: message.date,
            flags: message.flags,
            size: message.size,
            snippet: String::new(),
            deleted: false,
        }
    }

    pub fn hydrate(&mut self, meta: &crate::index::DocMeta) {
        self.account_id = meta.account_id.clone();
        self.mailbox = meta.mailbox.clone();
        self.thread_id = meta.thread_id.clone();
        self.message_id_header = meta.message_id_header.clone();
        self.subject = meta.subject.clone();
        self.from = meta.from.clone();
        self.to = meta.to.clone();
        self.cc = meta.cc.clone();
        self.date = meta.date;
        self.flags = meta.flags;
        self.size = meta.size;
        self.snippet = meta.snippet.clone();
    }

    pub fn from_message_with_kind(seq: u64, kind: u32, message: &Message) -> Self {
        let mut entry = Self::from_message(seq, message);
        entry.kind = kind;
        entry.deleted = kind == kind::DELETE;
        entry
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesPage {
    pub entries: Vec<ChangeEntry>,
    pub next_seq: u64,
    pub has_more: bool,
    pub history_lost: bool,
    pub epoch: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncCursor {
    pub lane: u16,
    pub seq: u64,
    pub epoch: [u8; 16],
}
