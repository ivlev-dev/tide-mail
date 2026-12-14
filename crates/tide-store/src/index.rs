use hnsw_rs::prelude::{DistL2, Hnsw};
use parking_lot::RwLock;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use rayon::prelude::*;
use rust_stemmers::{Algorithm, Stemmer};
use serde::{Deserialize, Serialize};
use tide_core::Message;
use unicode_segmentation::UnicodeSegmentation;

const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 500;
const POSTING_SHARDS: usize = 16;
#[cfg(not(test))]
const ANN_THRESHOLD: usize = 10_000;
#[cfg(test)]
const ANN_THRESHOLD: usize = 1_000;
const SUBJECT_WEIGHT: f64 = 2.5;
const BODY_WEIGHT: f64 = 1.0;
const FROM_WEIGHT: f64 = 1.5;
const TO_WEIGHT: f64 = 1.2;
const CC_WEIGHT: f64 = 1.0;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SearchQuery {
    pub account_id: Option<String>,
    pub mailbox: Option<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub text: Option<String>,
    pub embedding: Option<Vec<u8>>,
    pub embedding_weight: u64,
    pub flags_required: u64,
    pub flags_excluded: u64,
    pub date_from: Option<i64>,
    pub date_to: Option<i64>,
    pub limit: usize,
    pub offset: usize,
    pub include_deleted: bool,
}

impl SearchQuery {
    pub fn new() -> Self {
        Self {
            limit: DEFAULT_LIMIT,
            ..Self::default()
        }
    }

    pub fn account(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    pub fn subject(mut self, text: impl Into<String>) -> Self {
        self.subject = Some(text.into());
        self
    }

    pub fn body(mut self, text: impl Into<String>) -> Self {
        self.body = Some(text.into());
        self
    }

    pub fn from(mut self, text: impl Into<String>) -> Self {
        self.from = Some(text.into());
        self
    }

    pub fn to(mut self, text: impl Into<String>) -> Self {
        self.to = Some(text.into());
        self
    }

    pub fn cc(mut self, text: impl Into<String>) -> Self {
        self.cc = Some(text.into());
        self
    }

    pub fn similarity(mut self, embedding: &[f32]) -> Self {
        let embedding = normalize_embedding(embedding);
        let mut bytes = Vec::with_capacity(embedding.len() * 4);
        for value in embedding {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        self.embedding = Some(bytes);
        self.embedding_weight = 1000;
        self
    }

    pub fn flags_required(mut self, flags: u64) -> Self {
        self.flags_required = flags;
        self
    }

    pub fn flags_excluded(mut self, flags: u64) -> Self {
        self.flags_excluded = flags;
        self
    }

    pub fn date_from(mut self, date: i64) -> Self {
        self.date_from = Some(date);
        self
    }

    pub fn date_to(mut self, date: i64) -> Self {
        self.date_to = Some(date);
        self
    }

    pub fn mailbox(mut self, mailbox: impl Into<String>) -> Self {
        self.mailbox = Some(mailbox.into());
        self
    }

    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    pub fn offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }

    pub fn include_deleted(mut self, include: bool) -> Self {
        self.include_deleted = include;
        self
    }

    pub fn wants_snippet(&self) -> bool {
        self.text.is_some()
            || self.subject.is_some()
            || self.body.is_some()
            || self.from.is_some()
            || self.to.is_some()
            || self.cc.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub id: String,
    pub account_id: String,
    pub mailbox: String,
    pub subject: String,
    pub from: String,
    pub date: i64,
    pub flags: u64,
    pub score: u64,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocMeta {
    pub id: String,
    pub account_id: String,
    pub mailbox: String,
    pub subject: String,
    pub from: Vec<tide_core::Address>,
    pub to: Vec<tide_core::Address>,
    pub cc: Vec<tide_core::Address>,
    pub thread_id: String,
    pub message_id_header: String,
    pub size: u64,
    pub date: i64,
    pub flags: u64,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Doc {
    pub id: String,
    pub account_id: String,
    pub mailbox: String,
    pub subject: String,
    pub from_addresses: Vec<tide_core::Address>,
    pub to_addresses: Vec<tide_core::Address>,
    pub cc_addresses: Vec<tide_core::Address>,
    pub thread_id: String,
    pub message_id_header: String,
    pub size: u64,
    pub date: i64,
    pub flags: u64,
    pub snippet: String,
}

impl From<&Message> for Doc {
    fn from(message: &Message) -> Self {
        Self {
            id: message.id.clone(),
            account_id: message.account_id.clone(),
            mailbox: message.mailbox.clone(),
            subject: message.subject.clone(),
            from_addresses: message.from.clone(),
            to_addresses: message.to.clone(),
            cc_addresses: message.cc.clone(),
            thread_id: message.thread_id.clone(),
            message_id_header: message.message_id.clone(),
            size: message.size,
            date: message.date,
            flags: message.flags,
            snippet: message.body_text.chars().take(160).collect(),
        }
    }
}

fn format_addresses(addresses: &[tide_core::Address]) -> String {
    addresses
        .iter()
        .map(|address| {
            if let Some(name) = &address.name {
                format!("{name} <{}>", address.email)
            } else {
                address.email.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

impl Doc {
    pub fn meta(&self) -> DocMeta {
        DocMeta {
            id: self.id.clone(),
            account_id: self.account_id.clone(),
            mailbox: self.mailbox.clone(),
            subject: self.subject.clone(),
            from: self.from_addresses.clone(),
            to: self.to_addresses.clone(),
            cc: self.cc_addresses.clone(),
            thread_id: self.thread_id.clone(),
            message_id_header: self.message_id_header.clone(),
            size: self.size,
            date: self.date,
            flags: self.flags,
            snippet: self.snippet.clone(),
        }
    }
}

fn add_counters(accounts: &mut ahash::AHashMap<String, AccountCounters>, doc: &Doc) {
    let unread = doc.flags & tide_core::flags::SEEN == 0;
    let entry = accounts.entry(doc.account_id.clone()).or_default();
    entry.total += 1;
    if unread {
        entry.unread += 1;
    }
    let mailbox = entry.mailboxes.entry(doc.mailbox.clone()).or_default();
    mailbox.0 += 1;
    if unread {
        mailbox.1 += 1;
    }
}

fn remove_counters(accounts: &mut ahash::AHashMap<String, AccountCounters>, doc: &Doc) {
    let unread = doc.flags & tide_core::flags::SEEN == 0;
    let Some(entry) = accounts.get_mut(&doc.account_id) else {
        return;
    };
    entry.total = entry.total.saturating_sub(1);
    if unread {
        entry.unread = entry.unread.saturating_sub(1);
    }
    if let Some(mailbox) = entry.mailboxes.get_mut(&doc.mailbox) {
        mailbox.0 = mailbox.0.saturating_sub(1);
        if unread {
            mailbox.1 = mailbox.1.saturating_sub(1);
        }
        if mailbox.0 == 0 {
            entry.mailboxes.remove(&doc.mailbox);
        }
    }
}

fn move_counters(
    accounts: &mut ahash::AHashMap<String, AccountCounters>,
    account: &str,
    old_mailbox: &str,
    new_mailbox: &str,
    unread: bool,
) {
    let Some(entry) = accounts.get_mut(account) else {
        return;
    };
    if let Some(old) = entry.mailboxes.get_mut(old_mailbox) {
        old.0 = old.0.saturating_sub(1);
        if unread {
            old.1 = old.1.saturating_sub(1);
        }
        if old.0 == 0 {
            entry.mailboxes.remove(old_mailbox);
        }
    }
    let new = entry.mailboxes.entry(new_mailbox.to_string()).or_default();
    new.0 += 1;
    if unread {
        new.1 += 1;
    }
}

fn adjust_unread(accounts: &mut ahash::AHashMap<String, AccountCounters>, doc: &Doc, unread: bool) {
    let Some(entry) = accounts.get_mut(&doc.account_id) else {
        return;
    };
    if unread {
        entry.unread = entry.unread.saturating_sub(1);
        if let Some(mailbox) = entry.mailboxes.get_mut(&doc.mailbox) {
            mailbox.1 = mailbox.1.saturating_sub(1);
        }
    } else {
        entry.unread += 1;
        if let Some(mailbox) = entry.mailboxes.get_mut(&doc.mailbox) {
            mailbox.1 += 1;
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Posting {
    doc: u32,
    tf: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Postings {
    shards: Vec<ahash::AHashMap<String, Vec<Posting>>>,
}

impl Default for Postings {
    fn default() -> Self {
        Self {
            shards: (0..POSTING_SHARDS)
                .map(|_| ahash::AHashMap::new())
                .collect(),
        }
    }
}

impl Postings {
    fn shard(&self, term: &str) -> usize {
        if self.shards.len() <= 1 {
            return 0;
        }
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in term.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        (hash as usize) % self.shards.len()
    }

    fn get(&self, term: &str) -> Option<&Vec<Posting>> {
        self.shards[self.shard(term)].get(term)
    }

    fn push(&mut self, term: &str, posting: Posting) {
        let shard_index = self.shard(term);
        let shard = &mut self.shards[shard_index];
        if let Some(postings) = shard.get_mut(term) {
            postings.push(posting);
        } else {
            shard.insert(term.to_string(), vec![posting]);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Slot {
    doc: Doc,
    deleted: bool,
    length: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountCounters {
    pub total: u64,
    pub unread: u64,
    pub mailboxes: HashMap<String, (u64, u64)>,
}

type Ann = Arc<Hnsw<'static, f32, DistL2>>;
type AnnIndex = Arc<RwLock<Option<Ann>>>;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SearchIndex {
    slots: Vec<Slot>,
    by_id: ahash::AHashMap<String, u32>,
    subject_terms: Postings,
    body_terms: Postings,
    from_terms: Postings,
    to_terms: Postings,
    #[serde(default)]
    cc_terms: Postings,
    #[serde(default)]
    embeddings: ahash::AHashMap<String, Vec<f32>>,
    #[serde(default)]
    accounts: ahash::AHashMap<String, AccountCounters>,
    #[serde(skip)]
    ann: AnnIndex,
    total_length: u64,
    active_docs: u64,
}

impl std::fmt::Debug for SearchIndex {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SearchIndex")
            .field("slots", &self.slots.len())
            .field("active_docs", &self.active_docs)
            .field("embeddings", &self.embeddings.len())
            .finish()
    }
}

impl SearchIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn account_counters(&self, account_id: &str) -> Option<&AccountCounters> {
        self.accounts.get(account_id)
    }

    pub fn insert(&mut self, message: &Message) {
        self.insert_doc(Doc::from(message), &message.body_text);
    }

    pub(crate) fn insert_doc(&mut self, doc: Doc, body: &str) {
        if let Some(previous) = self.by_id.remove(&doc.id) {
            if let Some(slot) = self.slots.get_mut(previous as usize) {
                if !slot.deleted {
                    remove_counters(&mut self.accounts, &slot.doc);
                    slot.deleted = true;
                    self.active_docs = self.active_docs.saturating_sub(1);
                    self.total_length = self.total_length.saturating_sub(u64::from(slot.length));
                }
            }
        }
        self.embeddings.remove(&doc.id);
        self.invalidate_ann();
        let doc_id = match u32::try_from(self.slots.len()) {
            Ok(value) => value,
            Err(_) => return,
        };
        let subject_terms = tokenize_counts(&doc.subject);
        let body_terms = tokenize_counts(body);
        let from_terms = tokenize_counts(&format_addresses(&doc.from_addresses));
        let to_terms = tokenize_counts(&format_addresses(&doc.to_addresses));
        let cc_terms = tokenize_counts(&format_addresses(&doc.cc_addresses));
        let length = subject_terms
            .iter()
            .chain(body_terms.iter())
            .chain(from_terms.iter())
            .chain(to_terms.iter())
            .chain(cc_terms.iter())
            .map(|(_, count)| *count)
            .sum::<u32>();

        add_terms(&mut self.subject_terms, doc_id, subject_terms);
        add_terms(&mut self.body_terms, doc_id, body_terms);
        add_terms(&mut self.from_terms, doc_id, from_terms);
        add_terms(&mut self.to_terms, doc_id, to_terms);
        add_terms(&mut self.cc_terms, doc_id, cc_terms);
        add_counters(&mut self.accounts, &doc);
        let doc_id_value = doc.id.clone();
        self.slots.push(Slot {
            doc,
            deleted: false,
            length,
        });
        self.by_id.insert(doc_id_value, doc_id);
        self.active_docs += 1;
        self.total_length += length as u64;
        self.maybe_compact_slots();
    }

    pub fn delete(&mut self, id: &str) {
        self.embeddings.remove(id);
        self.invalidate_ann();
        if let Some(doc_id) = self.by_id.remove(id) {
            if let Some(slot) = self.slots.get_mut(doc_id as usize) {
                if !slot.deleted {
                    remove_counters(&mut self.accounts, &slot.doc);
                    slot.deleted = true;
                    self.active_docs = self.active_docs.saturating_sub(1);
                    self.total_length = self.total_length.saturating_sub(u64::from(slot.length));
                }
            }
        }
        self.maybe_compact_slots();
    }

    fn maybe_compact_slots(&mut self) {
        if self.slots.len() <= self.active_docs as usize * 2 + 1024 {
            return;
        }
        let old = std::mem::take(&mut self.slots);
        let mut mapping = vec![None; old.len()];
        let mut slots = Vec::with_capacity(self.active_docs as usize);
        for (index, slot) in old.into_iter().enumerate() {
            if slot.deleted {
                continue;
            }
            mapping[index] = Some(slots.len() as u32);
            slots.push(slot);
        }
        self.slots = slots;
        for doc_id in self.by_id.values_mut() {
            if let Some(mapped) = mapping.get(*doc_id as usize).copied().flatten() {
                *doc_id = mapped;
            }
        }
        for shard in &mut self.subject_terms.shards {
            remap_postings(shard, &mapping);
        }
        for shard in &mut self.body_terms.shards {
            remap_postings(shard, &mapping);
        }
        for shard in &mut self.from_terms.shards {
            remap_postings(shard, &mapping);
        }
        for shard in &mut self.to_terms.shards {
            remap_postings(shard, &mapping);
        }
        for shard in &mut self.cc_terms.shards {
            remap_postings(shard, &mapping);
        }
        self.invalidate_ann();
    }

    pub fn update_flags(&mut self, id: &str, flags: u64) {
        if let Some(doc_id) = self.by_id.get(id) {
            if let Some(slot) = self.slots.get_mut(*doc_id as usize) {
                let was_unread = slot.doc.flags & tide_core::flags::SEEN == 0;
                let is_unread = flags & tide_core::flags::SEEN == 0;
                if was_unread != is_unread {
                    adjust_unread(&mut self.accounts, &slot.doc, was_unread);
                }
                slot.doc.flags = flags;
            }
        }
    }

    pub fn set_embedding(&mut self, id: &str, embedding: Vec<f32>) {
        if self.by_id.contains_key(id) {
            self.embeddings
                .insert(id.to_string(), normalize_embedding(&embedding));
            self.invalidate_ann();
        }
    }

    fn invalidate_ann(&self) {
        *self.ann.write() = None;
    }

    fn ann_candidates(&self, query: &SearchQuery) -> Option<Vec<u32>> {
        let embedding = query.embedding.as_deref().map(decode_embedding)?;
        let ann = self.ann()?;
        let wanted = query
            .offset
            .saturating_add(query.limit.clamp(1, MAX_LIMIT))
            .saturating_mul(4)
            .max(32)
            .min(self.embeddings.len());
        let neighbours = ann.search(&embedding, wanted, wanted.saturating_mul(2).max(64));
        let mut seen = HashSet::new();
        let mut ids = Vec::with_capacity(neighbours.len());
        for neighbour in neighbours {
            if seen.insert(neighbour.d_id) {
                ids.push(neighbour.d_id as u32);
            }
        }
        Some(ids)
    }

    fn ann(&self) -> Option<Ann> {
        if self.embeddings.len() < ANN_THRESHOLD {
            return None;
        }
        if let Some(ann) = self.ann.read().as_ref() {
            return Some(Arc::clone(ann));
        }
        let ann = Hnsw::new(64, self.embeddings.len().max(64), 16, 200, DistL2);
        let mut items = self
            .embeddings
            .iter()
            .filter_map(|(id, embedding)| self.by_id.get(id).map(|doc_id| (*doc_id, embedding)))
            .collect::<Vec<_>>();
        items.sort_by_key(|(doc_id, _)| *doc_id);
        for (doc_id, embedding) in items {
            ann.insert((embedding.as_slice(), doc_id as usize));
        }
        let ann = Arc::new(ann);
        *self.ann.write() = Some(Arc::clone(&ann));
        Some(ann)
    }

    pub fn embedding(&self, id: &str) -> Option<&[f32]> {
        self.embeddings.get(id).map(Vec::as_slice)
    }

    pub fn move_message(&mut self, id: &str, account_id: &str, mailbox: &str) {
        if let Some(doc_id) = self.by_id.get(id) {
            if let Some(slot) = self.slots.get_mut(*doc_id as usize) {
                let old_mailbox = slot.doc.mailbox.clone();
                let account = slot.doc.account_id.clone();
                if old_mailbox != mailbox {
                    let unread = slot.doc.flags & tide_core::flags::SEEN == 0;
                    move_counters(&mut self.accounts, &account, &old_mailbox, mailbox, unread);
                }
                slot.doc.account_id = account_id.to_string();
                slot.doc.mailbox = mailbox.to_string();
            }
        }
    }

    pub fn get(&self, id: &str) -> Option<&Doc> {
        let doc_id = self.by_id.get(id)?;
        let slot = self.slots.get(*doc_id as usize)?;
        if slot.deleted { None } else { Some(&slot.doc) }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Doc> {
        self.slots
            .iter()
            .filter(|slot| !slot.deleted)
            .map(|slot| &slot.doc)
    }

    pub fn search(&self, query: &SearchQuery) -> Vec<SearchHit> {
        self.search_page(query).0
    }

    pub fn search_page(&self, query: &SearchQuery) -> (Vec<SearchHit>, usize) {
        if self.slots.is_empty() {
            return (Vec::new(), 0);
        }
        let mut constraints: Vec<HashSet<u32>> = Vec::new();
        let mut scored_terms: Vec<(TermSource, Arc<str>)> = Vec::new();

        if let Some(text) = query.text.as_deref() {
            for term in tokenize(text) {
                let mut docs = HashSet::new();
                collect_docs(&self.subject_terms, &term, &mut docs);
                collect_docs(&self.body_terms, &term, &mut docs);
                if docs.is_empty() {
                    return (Vec::new(), 0);
                }
                constraints.push(docs);
                scored_terms.push((TermSource::Text, term));
            }
        }
        if let Some(text) = query.subject.as_deref() {
            for term in tokenize(text) {
                let docs = docs_for(&self.subject_terms, &term);
                if docs.is_empty() {
                    return (Vec::new(), 0);
                }
                constraints.push(docs);
                scored_terms.push((TermSource::Subject, term));
            }
        }
        if let Some(text) = query.body.as_deref() {
            for term in tokenize(text) {
                let docs = docs_for(&self.body_terms, &term);
                if docs.is_empty() {
                    return (Vec::new(), 0);
                }
                constraints.push(docs);
                scored_terms.push((TermSource::Body, term));
            }
        }
        if let Some(text) = query.from.as_deref() {
            for term in tokenize(text) {
                let docs = docs_for(&self.from_terms, &term);
                if docs.is_empty() {
                    return (Vec::new(), 0);
                }
                constraints.push(docs);
                scored_terms.push((TermSource::From, term));
            }
        }
        if let Some(text) = query.to.as_deref() {
            for term in tokenize(text) {
                let docs = docs_for(&self.to_terms, &term);
                if docs.is_empty() {
                    return (Vec::new(), 0);
                }
                constraints.push(docs);
                scored_terms.push((TermSource::To, term));
            }
        }
        if let Some(text) = query.cc.as_deref() {
            for term in tokenize(text) {
                let docs = docs_for(&self.cc_terms, &term);
                if docs.is_empty() {
                    return (Vec::new(), 0);
                }
                constraints.push(docs);
                scored_terms.push((TermSource::Cc, term));
            }
        }

        let mut candidates: Vec<u32> = if constraints.is_empty() {
            self.slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| !slot.deleted)
                .map(|(index, _)| index as u32)
                .collect()
        } else {
            let mut smallest = constraints
                .iter()
                .min_by_key(|set| set.len())
                .cloned()
                .unwrap_or_default();
            for set in &constraints {
                smallest.retain(|doc| set.contains(doc));
                if smallest.is_empty() {
                    return (Vec::new(), 0);
                }
            }
            smallest.into_iter().collect()
        };
        if query.embedding.is_some() && constraints.is_empty() {
            if let Some(ann_candidates) = self.ann_candidates(query) {
                candidates = ann_candidates;
            }
        }

        let avgdl = if self.active_docs == 0 {
            1.0
        } else {
            self.total_length as f64 / self.active_docs as f64
        };
        if scored_terms.is_empty() && query.embedding.is_none() {
            let mut matching = self
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| self.matches_query(slot, query))
                .map(|(index, slot)| (index as u32, slot.doc.date))
                .collect::<Vec<_>>();
            let total = matching.len();
            let limit = query.limit.clamp(1, MAX_LIMIT);
            let keep = query.offset.saturating_add(limit).min(matching.len());
            if matching.len() > keep && keep > 0 {
                matching.select_nth_unstable_by(keep, |left, right| {
                    right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0))
                });
                matching.truncate(keep);
            }
            matching.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
            let hits = matching
                .into_iter()
                .skip(query.offset)
                .take(limit)
                .filter_map(|(doc_id, _)| {
                    let slot = self.slots.get(doc_id as usize)?;
                    Some(SearchHit {
                        id: slot.doc.id.clone(),
                        account_id: slot.doc.account_id.clone(),
                        mailbox: slot.doc.mailbox.clone(),
                        subject: slot.doc.subject.clone(),
                        from: format_addresses(&slot.doc.from_addresses),
                        date: slot.doc.date,
                        flags: slot.doc.flags,
                        score: 1000,
                        snippet: String::new(),
                    })
                })
                .collect();
            return (hits, total);
        }
        let scored_terms = scored_terms
            .iter()
            .map(|(source, term)| {
                let df = df_for(*source, self, term).max(1) as f64;
                let idf = ((self.active_docs as f64 - df + 0.5) / (df + 0.5) + 1.0).ln();
                (*source, term.clone(), idf)
            })
            .collect::<Vec<_>>();
        let query_embedding = query.embedding.as_deref().map(decode_embedding);
        let embedding_weight = query.embedding_weight as f64 / 1000.0;
        let score_one = |doc_id: u32| -> Option<(u32, u64, i64)> {
            let slot = self.slots.get(doc_id as usize)?;
            if !self.matches_query(slot, query) {
                return None;
            }
            let document_embedding = if query_embedding.is_some() {
                let embedding = self.embeddings.get(&slot.doc.id)?;
                Some(embedding.as_slice())
            } else {
                None
            };
            let mut score = if scored_terms.is_empty() {
                if query_embedding.is_some() { 0.0 } else { 1.0 }
            } else {
                let mut value = 0.0;
                for (source, term, idf) in &scored_terms {
                    let (term_frequency, weight) = match source {
                        TermSource::Subject => {
                            (tf(&self.subject_terms, term, doc_id), SUBJECT_WEIGHT)
                        }
                        TermSource::Body => (tf(&self.body_terms, term, doc_id), BODY_WEIGHT),
                        TermSource::From => (tf(&self.from_terms, term, doc_id), FROM_WEIGHT),
                        TermSource::To => (tf(&self.to_terms, term, doc_id), TO_WEIGHT),
                        TermSource::Cc => (tf(&self.cc_terms, term, doc_id), CC_WEIGHT),
                        TermSource::Text => (
                            tf(&self.subject_terms, term, doc_id)
                                + tf(&self.body_terms, term, doc_id),
                            1.0,
                        ),
                    };
                    if term_frequency == 0 {
                        continue;
                    }
                    let dl = f64::from(slot.length.max(1));
                    let denominator =
                        f64::from(term_frequency) + 1.2 * (1.0 - 0.75 + 0.75 * dl / avgdl.max(1.0));
                    value += weight * idf * (f64::from(term_frequency) * 2.2) / denominator;
                }
                value
            };
            if let (Some(query_embedding), Some(document_embedding)) =
                (&query_embedding, document_embedding)
            {
                score += cosine_similarity(query_embedding, document_embedding) * embedding_weight;
            }
            Some((
                doc_id,
                (score * 1_000_000_000.0).round() as u64,
                slot.doc.date,
            ))
        };
        let mut scored: Vec<(u32, u64, i64)> = if candidates.len() >= 4096 {
            candidates
                .par_iter()
                .filter_map(|doc_id| score_one(*doc_id))
                .collect()
        } else {
            candidates
                .iter()
                .filter_map(|doc_id| score_one(*doc_id))
                .collect()
        };

        let comparator = |left: &(u32, u64, i64), right: &(u32, u64, i64)| {
            right
                .1
                .cmp(&left.1)
                .then_with(|| right.2.cmp(&left.2))
                .then_with(|| left.0.cmp(&right.0))
        };
        let limit = query.limit.clamp(1, MAX_LIMIT);
        let total = scored.len();
        let keep = (query.offset.saturating_add(limit)).min(scored.len());
        if scored.len() > keep && keep > 0 {
            scored.select_nth_unstable_by(keep, comparator);
            scored.truncate(keep);
        }
        scored.sort_by(comparator);
        let hits = scored
            .into_iter()
            .skip(query.offset)
            .take(limit)
            .filter_map(|(doc_id, score, _)| {
                let slot = self.slots.get(doc_id as usize)?;
                Some(SearchHit {
                    id: slot.doc.id.clone(),
                    account_id: slot.doc.account_id.clone(),
                    mailbox: slot.doc.mailbox.clone(),
                    subject: slot.doc.subject.clone(),
                    from: format_addresses(&slot.doc.from_addresses),
                    date: slot.doc.date,
                    flags: slot.doc.flags,
                    score,
                    snippet: String::new(),
                })
            })
            .collect();
        (hits, total)
    }

    fn matches_query(&self, slot: &Slot, query: &SearchQuery) -> bool {
        if slot.deleted && !query.include_deleted {
            return false;
        }
        if let Some(account) = &query.account_id {
            if &slot.doc.account_id != account {
                return false;
            }
        }
        if let Some(mailbox) = &query.mailbox {
            if &slot.doc.mailbox != mailbox {
                return false;
            }
        }
        if !query.include_deleted && slot.doc.flags & tide_core::flags::DELETED != 0 {
            return false;
        }
        if query.flags_required != 0
            && slot.doc.flags & query.flags_required != query.flags_required
        {
            return false;
        }
        if query.flags_excluded != 0 && slot.doc.flags & query.flags_excluded != 0 {
            return false;
        }
        if let Some(from) = query.date_from {
            if slot.doc.date < from {
                return false;
            }
        }
        if let Some(to) = query.date_to {
            if slot.doc.date > to {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy)]
enum TermSource {
    Subject,
    Body,
    From,
    To,
    Cc,
    Text,
}

fn df_for(source: TermSource, index: &SearchIndex, term: &str) -> usize {
    match source {
        TermSource::Subject => index.subject_terms.get(term).map_or(0, Vec::len),
        TermSource::Body => index.body_terms.get(term).map_or(0, Vec::len),
        TermSource::From => index.from_terms.get(term).map_or(0, Vec::len),
        TermSource::To => index.to_terms.get(term).map_or(0, Vec::len),
        TermSource::Cc => index.cc_terms.get(term).map_or(0, Vec::len),
        TermSource::Text => {
            let mut docs = HashSet::new();
            collect_docs(&index.subject_terms, term, &mut docs);
            collect_docs(&index.body_terms, term, &mut docs);
            docs.len()
        }
    }
}

fn add_terms(target: &mut Postings, doc_id: u32, terms: Vec<(Arc<str>, u32)>) {
    for (term, tf) in terms {
        target.push(term.as_ref(), Posting { doc: doc_id, tf });
    }
}

fn remap_postings(map: &mut ahash::AHashMap<String, Vec<Posting>>, mapping: &[Option<u32>]) {
    for postings in map.values_mut() {
        postings.retain(|posting| mapping[posting.doc as usize].is_some());
        for posting in postings.iter_mut() {
            posting.doc = mapping[posting.doc as usize].expect("retained above");
        }
        postings.sort_by_key(|posting| posting.doc);
    }
    map.retain(|_, postings| !postings.is_empty());
}

fn tf(map: &Postings, term: &str, doc_id: u32) -> u32 {
    map.get(term)
        .and_then(|postings| {
            postings
                .binary_search_by_key(&doc_id, |posting| posting.doc)
                .ok()
                .map(|index| postings[index].tf)
        })
        .unwrap_or(0)
}

fn docs_for(map: &Postings, term: &str) -> HashSet<u32> {
    let mut docs = HashSet::new();
    collect_docs(map, term, &mut docs);
    docs
}

fn collect_docs(map: &Postings, term: &str, out: &mut HashSet<u32>) {
    if let Some(postings) = map.get(term) {
        out.extend(postings.iter().map(|posting| posting.doc));
    }
}

pub fn snippet_terms(query: &SearchQuery) -> Vec<String> {
    let mut terms = Vec::new();
    for value in [
        query.text.as_deref(),
        query.subject.as_deref(),
        query.body.as_deref(),
        query.from.as_deref(),
        query.to.as_deref(),
        query.cc.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        terms.extend(tokenize(value).into_iter().map(|term| term.to_string()));
    }
    terms
}

pub fn snippet_for_body(body: &str, terms: &[String]) -> String {
    let byte_pos = if body.is_ascii() {
        terms
            .iter()
            .find_map(|term| find_ascii_case_insensitive(body.as_bytes(), term.as_bytes()))
    } else {
        let lower = body.to_lowercase();
        terms.iter().find_map(|term| lower.find(term.as_str()))
    };
    let Some(byte_pos) = byte_pos else {
        return truncate_chars(body, 180);
    };
    let chars_before = if body.is_ascii() {
        byte_pos
    } else {
        body[..byte_pos].chars().count()
    };
    let start_chars = chars_before.saturating_sub(60);
    let start = char_to_byte(body, start_chars);
    let end = char_to_byte(body, start_chars + 180);
    let mut snippet = body[start..end].trim().to_string();
    if start > 0 {
        snippet.insert(0, '…');
    }
    if end < body.len() {
        snippet.push('…');
    }
    snippet
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

fn truncate_chars(value: &str, max: usize) -> String {
    let mut result: String = value.chars().take(max).collect();
    if value.chars().count() > max {
        result.push('…');
    }
    result
}

fn char_to_byte(value: &str, char_index: usize) -> usize {
    value
        .char_indices()
        .nth(char_index)
        .map(|(index, _)| index)
        .unwrap_or(value.len())
}

fn decode_embedding(bytes: &[u8]) -> Vec<f32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect()
}

fn normalize_embedding(values: &[f32]) -> Vec<f32> {
    let norm = values
        .iter()
        .map(|value| f64::from(*value) * f64::from(*value))
        .sum::<f64>()
        .sqrt();
    if norm == 0.0 {
        return values.to_vec();
    }
    values
        .iter()
        .map(|value| (f64::from(*value) / norm) as f32)
        .collect()
}

fn cosine_similarity(left: &[f32], right: &[f32]) -> f64 {
    left.iter()
        .zip(right)
        .map(|(left, right)| f64::from(*left) * f64::from(*right))
        .sum()
}

fn tokenize(value: &str) -> Vec<Arc<str>> {
    tokenize_counts(value)
        .into_iter()
        .map(|(term, _)| term)
        .collect()
}

fn tokenize_counts(value: &str) -> Vec<(Arc<str>, u32)> {
    let mut counts: ahash::AHashMap<Cow<'_, str>, u32> = ahash::AHashMap::new();
    if value.is_ascii() {
        for word in value.split(|character: char| {
            !character.is_ascii_alphanumeric() && character != '_' && character != '-'
        }) {
            add_token_count(word, &mut counts);
        }
    } else {
        for word in value.unicode_words() {
            add_token_count(word, &mut counts);
        }
    }
    let mut terms: ahash::AHashMap<Arc<str>, u32> = ahash::AHashMap::new();
    for (word, count) in counts {
        let stemmed = stem_cached(&word, word.chars().any(is_cyrillic));
        if !stemmed.is_empty() {
            *terms.entry(stemmed).or_default() += count;
        }
    }
    terms.into_iter().collect()
}

fn add_token_count<'a>(word: &'a str, counts: &mut ahash::AHashMap<Cow<'a, str>, u32>) {
    let lower: Cow<'a, str> = if word.is_ascii() {
        if word.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(word.to_ascii_lowercase())
        } else {
            Cow::Borrowed(word)
        }
    } else {
        Cow::Owned(word.to_lowercase())
    };
    let key = match lower {
        Cow::Borrowed(value) => Cow::Borrowed(value.trim_matches(|character: char| {
            !character.is_alphanumeric() && character != '_' && character != '-'
        })),
        Cow::Owned(value) => Cow::Owned(
            value
                .trim_matches(|character: char| {
                    !character.is_alphanumeric() && character != '_' && character != '-'
                })
                .to_string(),
        ),
    };
    if key.len() < 2 || key.len() > 64 || is_stopword(&key) || !key.chars().any(char::is_alphabetic)
    {
        return;
    }
    *counts.entry(key).or_default() += 1;
}

fn stem_cached(token: &str, cyrillic: bool) -> Arc<str> {
    thread_local! {
        static ENGLISH: RefCell<ahash::AHashMap<String, Arc<str>>> =
            RefCell::new(ahash::AHashMap::new());
        static RUSSIAN: RefCell<ahash::AHashMap<String, Arc<str>>> =
            RefCell::new(ahash::AHashMap::new());
    }
    if cyrillic {
        RUSSIAN.with(|cache| {
            let mut cache = cache.borrow_mut();
            if let Some(value) = cache.get(token) {
                return Arc::clone(value);
            }
            let value: Arc<str> = Arc::from(russian_stemmer().stem(token).into_owned());
            if cache.len() > 100_000 {
                cache.clear();
            }
            cache.insert(token.to_string(), Arc::clone(&value));
            value
        })
    } else {
        ENGLISH.with(|cache| {
            let mut cache = cache.borrow_mut();
            if let Some(value) = cache.get(token) {
                return Arc::clone(value);
            }
            let value: Arc<str> = Arc::from(english_stemmer().stem(token).into_owned());
            if cache.len() > 100_000 {
                cache.clear();
            }
            cache.insert(token.to_string(), Arc::clone(&value));
            value
        })
    }
}

fn is_cyrillic(character: char) -> bool {
    matches!(character, '\u{0400}'..='\u{04FF}')
}

fn english_stemmer() -> &'static Stemmer {
    static STEMMER: OnceLock<Stemmer> = OnceLock::new();
    STEMMER.get_or_init(|| Stemmer::create(Algorithm::English))
}

fn russian_stemmer() -> &'static Stemmer {
    static STEMMER: OnceLock<Stemmer> = OnceLock::new();
    STEMMER.get_or_init(|| Stemmer::create(Algorithm::Russian))
}

fn is_stopword(word: &str) -> bool {
    static WORDS: OnceLock<ahash::AHashSet<&'static str>> = OnceLock::new();
    let words = WORDS.get_or_init(|| STOPWORDS.iter().copied().collect());
    words.contains(word)
}

const STOPWORDS: &[&str] = &[
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "has",
    "he",
    "in",
    "is",
    "it",
    "its",
    "of",
    "on",
    "that",
    "the",
    "to",
    "was",
    "were",
    "will",
    "with",
    "this",
    "these",
    "those",
    "or",
    "not",
    "but",
    "you",
    "your",
    "we",
    "our",
    "и",
    "в",
    "во",
    "не",
    "что",
    "он",
    "на",
    "я",
    "с",
    "со",
    "как",
    "а",
    "то",
    "все",
    "она",
    "так",
    "его",
    "но",
    "да",
    "ты",
    "к",
    "у",
    "же",
    "вы",
    "за",
    "бы",
    "по",
    "только",
    "ее",
    "мне",
    "было",
    "вот",
    "от",
    "меня",
    "еще",
    "нет",
    "о",
    "из",
    "ему",
    "теперь",
    "когда",
    "даже",
    "ну",
    "вдруг",
    "ли",
    "если",
    "уже",
    "или",
    "ни",
    "быть",
    "был",
    "него",
    "до",
    "вас",
    "нибудь",
    "опять",
    "уж",
    "вам",
    "ведь",
    "там",
    "потом",
    "себя",
    "ничего",
    "ей",
    "может",
    "они",
    "тут",
    "где",
    "есть",
    "надо",
    "ней",
    "для",
    "мы",
    "тебя",
    "их",
    "чем",
    "была",
    "сам",
    "чтоб",
    "без",
    "будто",
    "чего",
    "раз",
    "тоже",
    "себе",
    "под",
    "будет",
    "ж",
    "тогда",
    "кто",
    "этот",
    "того",
    "потому",
    "этого",
    "какой",
    "совсем",
    "ним",
    "здесь",
    "этом",
    "один",
    "почти",
    "мой",
    "тем",
    "чтобы",
    "нее",
    "сейчас",
    "были",
    "куда",
    "зачем",
    "всех",
    "никогда",
    "можно",
    "при",
    "наконец",
    "два",
    "об",
    "другой",
    "хоть",
    "после",
    "над",
    "больше",
    "тот",
    "через",
    "эти",
    "нас",
    "про",
    "всего",
    "них",
    "какая",
    "много",
    "разве",
    "три",
    "эту",
    "моя",
    "впрочем",
    "хорошо",
    "свою",
    "этой",
    "перед",
    "иногда",
    "лучше",
    "чуть",
    "том",
    "нельзя",
    "такой",
    "им",
    "более",
    "всегда",
    "конечно",
    "всю",
    "между",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardedIndexSnapshot {
    shards: Vec<SearchIndex>,
}

pub struct ShardedIndex {
    shards: Vec<RwLock<SearchIndex>>,
    locations: RwLock<HashMap<String, usize>>,
    caches: Vec<RwLock<HashMap<SearchQuery, CachedSearch>>>,
    versions: Vec<std::sync::atomic::AtomicU64>,
    cache: RwLock<HashMap<SearchQuery, CachedSearch>>,
    version: std::sync::atomic::AtomicU64,
}

#[derive(Clone)]
struct CachedSearch {
    version: u64,
    hits: Vec<SearchHit>,
    total: usize,
}

impl Default for ShardedIndex {
    fn default() -> Self {
        Self::new(16)
    }
}

impl ShardedIndex {
    pub fn new(shards: usize) -> Self {
        let shards = shards.max(1);
        Self {
            shards: (0..shards)
                .map(|_| RwLock::new(SearchIndex::new()))
                .collect(),
            locations: RwLock::new(HashMap::new()),
            caches: (0..shards).map(|_| RwLock::new(HashMap::new())).collect(),
            versions: (0..shards)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect(),
            cache: RwLock::new(HashMap::new()),
            version: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn invalidate(&self) {
        self.version
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn version(&self) -> u64 {
        self.version.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn invalidate_shard(&self, shard: usize) {
        self.versions[shard].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.invalidate();
    }

    pub fn from_snapshot(snapshot: ShardedIndexSnapshot) -> Self {
        let shards = snapshot.shards.len().max(1);
        let mut locations = HashMap::new();
        for (shard, index) in snapshot.shards.iter().enumerate() {
            for doc in index.iter() {
                locations.insert(doc.id.clone(), shard);
            }
        }
        Self {
            shards: snapshot.shards.into_iter().map(RwLock::new).collect(),
            locations: RwLock::new(locations),
            caches: (0..shards).map(|_| RwLock::new(HashMap::new())).collect(),
            versions: (0..shards)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect(),
            cache: RwLock::new(HashMap::new()),
            version: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn snapshot(&self) -> ShardedIndexSnapshot {
        ShardedIndexSnapshot {
            shards: self
                .shards
                .iter()
                .map(|shard| shard.read().clone())
                .collect(),
        }
    }

    fn shard_for(&self, account_id: &str) -> usize {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in account_id.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        (hash as usize) % self.shards.len()
    }

    fn find_shard(&self, id: &str) -> Option<usize> {
        self.locations.read().get(id).copied()
    }

    pub fn insert(&self, message: &Message) {
        let shard = self.shard_for(&message.account_id);
        self.shards[shard].write().insert(message);
        self.locations.write().insert(message.id.clone(), shard);
        self.invalidate_shard(shard);
    }

    pub fn delete(&self, id: &str) {
        if let Some(shard) = self.find_shard(id) {
            self.shards[shard].write().delete(id);
            self.locations.write().remove(id);
            self.invalidate_shard(shard);
        }
    }

    pub fn update_flags(&self, id: &str, flags: u64) {
        if let Some(shard) = self.find_shard(id) {
            self.shards[shard].write().update_flags(id, flags);
            self.invalidate_shard(shard);
        }
    }

    pub fn set_embedding(&self, id: &str, embedding: Vec<f32>) {
        if let Some(shard) = self.find_shard(id) {
            self.shards[shard].write().set_embedding(id, embedding);
            self.invalidate_shard(shard);
        }
    }

    pub fn embedding(&self, id: &str) -> Option<Vec<f32>> {
        let shard = self.find_shard(id)?;
        self.shards[shard].read().embedding(id).map(<[f32]>::to_vec)
    }

    pub fn move_message(&self, id: &str, account_id: &str, mailbox: &str) {
        let Some(old_shard) = self.find_shard(id) else {
            return;
        };
        let target = self.shard_for(account_id);
        if old_shard == target {
            self.shards[target]
                .write()
                .move_message(id, account_id, mailbox);
            self.invalidate_shard(target);
            return;
        }
        let doc = self.shards[old_shard].read().get(id).cloned();
        if let Some(mut doc) = doc {
            self.shards[old_shard].write().delete(id);
            doc.account_id = account_id.to_string();
            doc.mailbox = mailbox.to_string();
            let body = doc.snippet.clone();
            self.shards[target].write().insert_doc(doc, &body);
            self.locations.write().insert(id.to_string(), target);
            self.invalidate_shard(old_shard);
            self.invalidate_shard(target);
        }
    }

    pub fn get(&self, id: &str) -> Option<Doc> {
        let shard = self.find_shard(id)?;
        self.shards[shard].read().get(id).cloned()
    }

    pub fn get_meta(&self, id: &str) -> Option<DocMeta> {
        let shard = self.find_shard(id)?;
        self.shards[shard].read().get(id).map(Doc::meta)
    }

    pub fn account_counters(&self, account_id: &str) -> Option<AccountCounters> {
        let shard = self.shard_for(account_id);
        self.shards[shard]
            .read()
            .account_counters(account_id)
            .cloned()
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.read().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn ids(&self) -> Vec<String> {
        self.shards
            .iter()
            .flat_map(|shard| {
                shard
                    .read()
                    .iter()
                    .map(|doc| doc.id.clone())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub fn for_each_doc_for_account<F: FnMut(&Doc)>(&self, account_id: &str, mut callback: F) {
        let shard = self.shards[self.shard_for(account_id)].read();
        for doc in shard.iter().filter(|doc| doc.account_id == account_id) {
            callback(doc);
        }
    }

    pub fn insert_many(&self, messages: &[&Message]) {
        let mut by_shard: HashMap<usize, Vec<&Message>> = HashMap::new();
        for message in messages {
            by_shard
                .entry(self.shard_for(&message.account_id))
                .or_default()
                .push(*message);
        }
        for (shard, messages) in by_shard {
            let mut index = self.shards[shard].write();
            let ids = messages
                .iter()
                .map(|message| message.id.clone())
                .collect::<Vec<_>>();
            for message in messages {
                index.insert(message);
            }
            drop(index);
            let mut locations = self.locations.write();
            for id in ids {
                locations.insert(id, shard);
            }
            drop(locations);
            self.invalidate_shard(shard);
        }
    }

    pub fn docs_for_account(&self, account_id: &str) -> Vec<Doc> {
        self.shards[self.shard_for(account_id)]
            .read()
            .iter()
            .filter(|doc| doc.account_id == account_id)
            .cloned()
            .collect()
    }

    pub fn ids_in_folder(&self, account_id: &str, mailbox: &str) -> Vec<String> {
        self.shards[self.shard_for(account_id)]
            .read()
            .iter()
            .filter(|doc| doc.account_id == account_id && doc.mailbox == mailbox)
            .map(|doc| doc.id.clone())
            .collect()
    }

    pub fn search(&self, query: &SearchQuery) -> Vec<SearchHit> {
        self.search_page(query).0
    }

    pub fn search_page(&self, query: &SearchQuery) -> (Vec<SearchHit>, usize) {
        if let Some(account) = &query.account_id {
            let shard = self.shard_for(account);
            let version = self.versions[shard].load(std::sync::atomic::Ordering::Relaxed);
            if let Some(cached) = self.caches[shard].read().get(query) {
                if cached.version == version {
                    return (cached.hits.clone(), cached.total);
                }
            }
            let (hits, total) = self.shards[shard].read().search_page(query);
            let mut cache = self.caches[shard].write();
            if cache.len() > 128 {
                cache.clear();
            }
            cache.insert(
                query.clone(),
                CachedSearch {
                    version,
                    hits: hits.clone(),
                    total,
                },
            );
            return (hits, total);
        }
        let version = self.version.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(cached) = self.cache.read().get(query) {
            if cached.version == version {
                return (cached.hits.clone(), cached.total);
            }
        }
        let (hits, total) = self.search_uncached_page(query);
        let mut cache = self.cache.write();
        if cache.len() > 512 {
            cache.clear();
        }
        cache.insert(
            query.clone(),
            CachedSearch {
                version,
                hits: hits.clone(),
                total,
            },
        );
        (hits, total)
    }

    fn search_uncached_page(&self, query: &SearchQuery) -> (Vec<SearchHit>, usize) {
        let limit = query.limit.clamp(1, MAX_LIMIT);
        let per_shard = self
            .shards
            .par_iter()
            .map(|shard| {
                let mut shard_query = query.clone();
                shard_query.limit = (query.offset + limit).min(MAX_LIMIT);
                shard_query.offset = 0;
                shard.read().search_page(&shard_query)
            })
            .collect::<Vec<_>>();
        let total = per_shard.iter().map(|(_, total)| *total).sum();
        let mut hits = per_shard
            .into_iter()
            .flat_map(|(hits, _)| hits)
            .collect::<Vec<_>>();
        hits.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| right.date.cmp(&left.date))
                .then_with(|| left.id.cmp(&right.id))
        });
        (
            hits.into_iter().skip(query.offset).take(limit).collect(),
            total,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tide_core::{Address, Message};

    fn message(id: &str, account: &str, subject: &str, body: &str) -> Message {
        Message {
            id: id.into(),
            account_id: account.into(),
            mailbox: "INBOX".into(),
            subject: subject.into(),
            body_text: body.into(),
            from: vec![Address {
                email: "sender@example.com".into(),
                name: Some("Sender".into()),
            }],
            date: 1_700_000_000_000,
            ..Message::default()
        }
    }

    #[test]
    fn finds_subject_and_body_terms() {
        let mut index = SearchIndex::new();
        index.insert(&message("1", "a", "Quarterly report", "revenue growth"));
        index.insert(&message("2", "a", "Lunch", "quarterly planning"));
        index.insert(&message("3", "b", "Quarterly report", "other account"));

        let hits = index.search(&SearchQuery::new().account("a").text("quarterly"));
        assert_eq!(hits.len(), 2);
        let subject_hits = index.search(&SearchQuery::new().account("a").subject("report"));
        assert_eq!(subject_hits.len(), 1);
        assert_eq!(subject_hits[0].id, "1");
    }

    #[test]
    fn respects_account_and_mailbox_filters() {
        let mut index = SearchIndex::new();
        index.insert(&message("1", "a", "hello", "world"));
        index.insert(&message("2", "b", "hello", "world"));
        let hits = index.search(&SearchQuery::new().account("b").text("hello"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "2");
        let hits = index.search(&SearchQuery::new().mailbox("INBOX").text("hello"));
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn sharded_index_routes_and_moves_accounts() {
        let index = ShardedIndex::new(4);
        index.insert(&message("1", "alice", "invoice", "body"));
        index.insert(&message("2", "bob", "invoice", "body"));
        index.insert(&message("3", "carol", "other", "body"));
        assert_eq!(index.len(), 3);
        assert_eq!(
            index
                .search(&SearchQuery::new().account("alice").text("invoice"))
                .len(),
            1
        );
        assert_eq!(index.search(&SearchQuery::new().text("invoice")).len(), 2);
        index.move_message("1", "bob", "INBOX");
        assert_eq!(
            index
                .search(&SearchQuery::new().account("alice").text("invoice"))
                .len(),
            0
        );
        assert_eq!(
            index
                .search(&SearchQuery::new().account("bob").text("invoice"))
                .len(),
            2
        );
    }

    #[test]
    fn delete_hides_message() {
        let mut index = SearchIndex::new();
        index.insert(&message("1", "a", "hello", "world"));
        index.delete("1");
        assert!(index.get("1").is_none());
        assert!(index.search(&SearchQuery::new().text("hello")).is_empty());
    }

    #[test]
    fn replaces_duplicate_id() {
        let mut index = SearchIndex::new();
        index.insert(&message("1", "a", "old subject", "old body"));
        index.insert(&message("1", "a", "new subject", "new body"));
        assert_eq!(index.len(), 1);
        let hits = index.search(&SearchQuery::new().text("new"));
        assert_eq!(hits.len(), 1);
        assert!(index.search(&SearchQuery::new().text("old")).is_empty());
    }

    #[test]
    fn reports_total_before_pagination() {
        let mut index = SearchIndex::new();
        index.insert(&message("1", "a", "quarterly report", "body"));
        index.insert(&message("2", "a", "quarterly plan", "body"));
        index.insert(&message("3", "a", "quarterly review", "body"));
        let (hits, total) =
            index.search_page(&SearchQuery::new().account("a").text("quarterly").limit(1));
        assert_eq!(hits.len(), 1);
        assert_eq!(total, 3);
    }

    #[test]
    fn indexes_to_and_cc() {
        let mut index = SearchIndex::new();
        let mut message = message("1", "a", "hello", "world");
        message.to = vec![Address {
            email: "bob@example.com".into(),
            name: Some("Bob".into()),
        }];
        message.cc = vec![Address {
            email: "carol@example.com".into(),
            name: None,
        }];
        index.insert(&message);
        assert_eq!(
            index
                .search(&SearchQuery::new().to("bob@example.com"))
                .len(),
            1
        );
        assert_eq!(
            index
                .search(&SearchQuery::new().cc("carol@example.com"))
                .len(),
            1
        );
    }

    #[test]
    fn filters_flags_and_dates() {
        let mut index = SearchIndex::new();
        let mut first = message("1", "a", "hello", "world");
        first.flags = tide_core::flags::SEEN;
        first.date = 1_000;
        let mut second = message("2", "a", "hello", "world");
        second.flags = tide_core::flags::FLAGGED;
        second.date = 2_000;
        index.insert(&first);
        index.insert(&second);
        let hits = index.search(
            &SearchQuery::new()
                .text("hello")
                .flags_required(tide_core::flags::SEEN),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "1");
        let hits = index.search(
            &SearchQuery::new()
                .text("hello")
                .flags_excluded(tide_core::flags::FLAGGED),
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "1");
        let hits = index.search(&SearchQuery::new().text("hello").date_from(1_500));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "2");
        let hits = index.search(&SearchQuery::new().text("hello").date_to(1_500));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "1");
    }

    #[test]
    fn uses_sixteen_postings_shards() {
        let index = SearchIndex::new();
        assert_eq!(index.subject_terms.shards.len(), POSTING_SHARDS);
        assert_eq!(index.body_terms.shards.len(), POSTING_SHARDS);
        assert_eq!(index.from_terms.shards.len(), POSTING_SHARDS);
        assert_eq!(index.to_terms.shards.len(), POSTING_SHARDS);
        assert_eq!(index.cc_terms.shards.len(), POSTING_SHARDS);
    }

    #[test]
    fn sharded_index_reports_total_across_shards() {
        let index = ShardedIndex::new(4);
        index.insert(&message("1", "alice", "invoice", "body"));
        index.insert(&message("2", "bob", "invoice", "body"));
        index.insert(&message("3", "carol", "other", "body"));
        let (hits, total) = index.search_page(&SearchQuery::new().text("invoice").limit(1));
        assert_eq!(hits.len(), 1);
        assert_eq!(total, 2);
    }

    #[test]
    fn compacts_deleted_slots() {
        let mut index = SearchIndex::new();
        for id in 0..4000 {
            index.insert(&message(
                &id.to_string(),
                "a",
                "invoice",
                "payment terms and project update",
            ));
        }
        for id in 0..3000 {
            index.delete(&id.to_string());
        }
        assert!(index.slots.len() < 1500);
        let hits = index.search(&SearchQuery::new().text("invoice"));
        assert_eq!(hits.len(), 50);
        assert!(index.get("3999").is_some());
        assert!(index.get("0").is_none());
    }

    #[test]
    fn ann_finds_nearest_above_threshold() {
        let target = ANN_THRESHOLD + 49;
        let mut index = SearchIndex::new();
        for id in 0..(ANN_THRESHOLD + 50) {
            index.insert(&message(&id.to_string(), "a", "invoice", "body"));
            let angle = id as f32 * 0.017;
            index.set_embedding(&id.to_string(), vec![angle.sin(), angle.cos()]);
        }
        let angle = target as f32 * 0.017;
        let query = SearchQuery::new()
            .account("a")
            .similarity(&[angle.sin(), angle.cos()])
            .limit(1);
        let hits = index.search(&query);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, target.to_string());
    }

    #[test]
    fn finds_similar_by_embedding() {
        let mut index = SearchIndex::new();
        index.insert(&message("1", "a", "first", "body"));
        index.insert(&message("2", "a", "second", "body"));
        index.set_embedding("1", vec![1.0, 0.0]);
        index.set_embedding("2", vec![0.0, 1.0]);
        let hits = index.search(&SearchQuery::new().account("a").similarity(&[1.0, 0.0]));
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "1");
    }
}
