//! The search index: one tantivy index per user, with Japanese tokenized by lindera (IPADIC).
//!
//! The index holds subject, sender, recipients, date, the body's index terms and where the
//! message lives on IMAP. Bodies themselves are not stored (the body cache handles those).
//! Each user gets their own directory, removed together with the user. tantivy can't encrypt,
//! so the directory should sit on an encrypted volume; index terms still reveal content.

use std::collections::HashMap;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use lindera::analysis::character_filter::unicode_normalize::{
    UnicodeNormalizeCharacterFilter, UnicodeNormalizeKind,
};
use lindera::analysis::token_filter::lowercase::LowercaseTokenFilter;
use lindera::dictionary::load_dictionary;
use lindera::mode::Mode;
use lindera::segmenter::Segmenter;
use lindera_tantivy::tokenizer::LinderaTokenizer;
use tantivy::collector::{Count, DocSetCollector, TopDocs};
use tantivy::query::{AllQuery, BooleanQuery, Occur, Query, QueryParser, RangeQuery, TermQuery};
use tantivy::schema::{
    FAST, Field, INDEXED, IndexRecordOption, STORED, STRING, Schema, TextFieldIndexing,
    TextOptions, Value,
};
use tantivy::{
    DocAddress, Index, IndexReader, IndexWriter, Order, ReloadPolicy, TantivyDocument, Term,
};

const TOKENIZER: &str = "ja";
const WRITER_MEMORY: usize = 20_000_000;

#[derive(Clone, Copy)]
struct Fields {
    key: Field,
    account: Field,
    folder: Field,
    folder_key: Field,
    uid_validity: Field,
    uid: Field,
    date: Field,
    subject: Field,
    from: Field,
    to: Field,
    body: Field,
    addr: Field,
}

fn schema() -> (Schema, Fields) {
    let mut b = Schema::builder();
    let text = |stored: bool| {
        let opts = TextOptions::default().set_indexing_options(
            TextFieldIndexing::default()
                .set_tokenizer(TOKENIZER)
                .set_index_option(IndexRecordOption::WithFreqsAndPositions),
        );
        if stored { opts.set_stored() } else { opts }
    };
    let fields = Fields {
        key: b.add_text_field("key", STRING | STORED),
        account: b.add_text_field("account", STRING | STORED),
        folder: b.add_text_field("folder", STRING | STORED),
        folder_key: b.add_text_field("folder_key", STRING),
        uid_validity: b.add_u64_field("uid_validity", INDEXED | STORED | FAST),
        uid: b.add_u64_field("uid", INDEXED | STORED | FAST),
        date: b.add_i64_field("date", INDEXED | STORED | FAST),
        subject: b.add_text_field("subject", text(true)),
        from: b.add_text_field("from", text(true)),
        to: b.add_text_field("to", text(false)),
        body: b.add_text_field("body", text(false)),
        addr: b.add_text_field("addr", STRING),
    };
    (b.build(), fields)
}

fn folder_key(account_id: &str, folder: &str) -> String {
    format!("{account_id}\u{1f}{folder}")
}

/// Builds the Japanese analyzer: NFKC (full-width ASCII to half-width, etc.), IPADIC, lowercase.
fn tokenizer() -> Result<LinderaTokenizer> {
    let dictionary = load_dictionary("embedded://ipadic").map_err(|e| anyhow!("{e}"))?;
    let segmenter = Segmenter::new(Mode::Normal, dictionary, None);
    let mut t = LinderaTokenizer::from_segmenter(segmenter);
    t.append_character_filter(
        UnicodeNormalizeCharacterFilter::new(UnicodeNormalizeKind::NFKC).into(),
    )
    .append_token_filter(LowercaseTokenFilter::new().into());
    Ok(t)
}

/// One message to index.
#[derive(Debug, Clone, Default)]
pub struct IndexedMessage {
    pub account_id: String,
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
    pub date: i64,
    pub subject: String,
    pub from: String,
    /// To and Cc, display form.
    pub to: String,
    pub body: String,
    /// Bare lowercase addresses the user wrote to: everyone on a message the user sent, nothing
    /// for mail from others. A stranger mailing the user must not become a known correspondent.
    pub written_to: Vec<String>,
}

/// What to search for. `accounts` must be the caller's own account IDs.
#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub text: String,
    pub accounts: Vec<String>,
    pub folder: Option<String>,
    pub from: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: usize,
    pub newest_first: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub account_id: String,
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
    pub date: i64,
    pub subject: Option<String>,
    pub from: Option<String>,
}

/// All users' indexes. Opened lazily and kept open.
pub struct SearchIndex {
    root: Option<PathBuf>,
    tokenizer: LinderaTokenizer,
    users: Mutex<HashMap<String, Arc<UserIndex>>>,
}

impl SearchIndex {
    /// Indexes under `root/<user_id>`.
    pub fn on_disk(root: &Path) -> Result<Self> {
        std::fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
        Ok(Self {
            root: Some(root.to_owned()),
            tokenizer: tokenizer()?,
            users: Mutex::default(),
        })
    }

    /// Indexes in memory (tests).
    pub fn in_memory() -> Result<Self> {
        Ok(Self {
            root: None,
            tokenizer: tokenizer()?,
            users: Mutex::default(),
        })
    }

    pub fn user(&self, user_id: &str) -> Result<Arc<UserIndex>> {
        anyhow::ensure!(is_safe_dir_name(user_id), "invalid user id");
        let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(u) = users.get(user_id) {
            return Ok(u.clone());
        }
        let (schema, fields) = schema();
        let index = match &self.root {
            Some(root) => {
                let dir = root.join(user_id);
                std::fs::create_dir_all(&dir)?;
                let mmap = tantivy::directory::MmapDirectory::open(&dir)?;
                Index::open_or_create(mmap, schema)?
            }
            None => Index::create_in_ram(schema),
        };
        index
            .tokenizers()
            .register(TOKENIZER, self.tokenizer.clone());
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        let u = Arc::new(UserIndex {
            index,
            reader,
            fields,
            write: Mutex::new(()),
        });
        users.insert(user_id.to_owned(), u.clone());
        Ok(u)
    }

    /// Drops a user's index and deletes its directory.
    pub fn delete_user(&self, user_id: &str) -> Result<()> {
        anyhow::ensure!(is_safe_dir_name(user_id), "invalid user id");
        self.users
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(user_id);
        if let Some(root) = &self.root {
            let dir = root.join(user_id);
            if dir.exists() {
                std::fs::remove_dir_all(&dir)
                    .with_context(|| format!("removing {}", dir.display()))?;
            }
        }
        Ok(())
    }
}

/// User IDs are UUIDs; anything else must never reach the file system.
fn is_safe_dir_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub struct UserIndex {
    index: Index,
    reader: IndexReader,
    fields: Fields,
    /// Serializes writers in this process (tantivy allows one writer per index).
    write: Mutex<()>,
}

/// A batch of changes, committed together.
pub struct Batch<'a> {
    writer: IndexWriter,
    fields: Fields,
    _guard: std::sync::MutexGuard<'a, ()>,
}

impl Batch<'_> {
    pub fn add(&mut self, m: &IndexedMessage) -> Result<()> {
        let f = self.fields;
        self.delete_message(&m.account_id, &m.folder, m.uid_validity, m.uid);
        let mut doc = TantivyDocument::default();
        doc.add_text(
            f.key,
            message_key(&m.account_id, &m.folder, m.uid_validity, m.uid),
        );
        doc.add_text(f.account, &m.account_id);
        doc.add_text(f.folder, &m.folder);
        doc.add_text(f.folder_key, folder_key(&m.account_id, &m.folder));
        doc.add_u64(f.uid_validity, m.uid_validity.into());
        doc.add_u64(f.uid, m.uid.into());
        doc.add_i64(f.date, m.date);
        doc.add_text(f.subject, &m.subject);
        doc.add_text(f.from, &m.from);
        doc.add_text(f.to, &m.to);
        doc.add_text(f.body, &m.body);
        for a in &m.written_to {
            doc.add_text(f.addr, a);
        }
        self.writer.add_document(doc)?;
        Ok(())
    }

    pub fn delete_message(&mut self, account_id: &str, folder: &str, uid_validity: u32, uid: u32) {
        self.writer.delete_term(Term::from_field_text(
            self.fields.key,
            &message_key(account_id, folder, uid_validity, uid),
        ));
    }

    pub fn delete_folder(&mut self, account_id: &str, folder: &str) {
        self.writer.delete_term(Term::from_field_text(
            self.fields.folder_key,
            &folder_key(account_id, folder),
        ));
    }

    pub fn delete_account(&mut self, account_id: &str) {
        self.writer
            .delete_term(Term::from_field_text(self.fields.account, account_id));
    }

    fn commit(mut self) -> Result<()> {
        self.writer.commit()?;
        self.writer.wait_merging_threads()?;
        Ok(())
    }
}

fn message_key(account_id: &str, folder: &str, uid_validity: u32, uid: u32) -> String {
    format!("{account_id}:{uid_validity}:{uid}:{folder}")
}

impl UserIndex {
    /// Runs `f` with a writer and commits. Blocks other writers of this user meanwhile.
    pub fn write<T>(&self, f: impl FnOnce(&mut Batch<'_>) -> Result<T>) -> Result<T> {
        let guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let writer = self
            .index
            .writer_with_num_threads(1, WRITER_MEMORY)
            .context("opening the index writer")?;
        let mut batch = Batch {
            writer,
            fields: self.fields,
            _guard: guard,
        };
        let out = f(&mut batch)?;
        batch.commit()?;
        self.reader.reload()?;
        Ok(out)
    }

    /// The (UIDVALIDITY, UID) pairs indexed for a folder.
    pub fn folder_uids(&self, account_id: &str, folder: &str) -> Result<Vec<(u32, u32)>> {
        let searcher = self.reader.searcher();
        let q = TermQuery::new(
            Term::from_field_text(self.fields.folder_key, &folder_key(account_id, folder)),
            IndexRecordOption::Basic,
        );
        let docs = searcher.search(&q, &DocSetCollector)?;
        let mut out = Vec::with_capacity(docs.len());
        for addr in docs {
            let seg = searcher.segment_reader(addr.segment_ord);
            let ff = seg.fast_fields();
            let uv = ff.u64("uid_validity")?.first(addr.doc_id).unwrap_or(0);
            let uid = ff.u64("uid")?.first(addr.doc_id).unwrap_or(0);
            out.push((uv as u32, uid as u32));
        }
        Ok(out)
    }

    pub fn count_account(&self, account_id: &str) -> Result<usize> {
        let q = TermQuery::new(
            Term::from_field_text(self.fields.account, account_id),
            IndexRecordOption::Basic,
        );
        Ok(self.reader.searcher().search(&q, &Count)?)
    }

    /// Whether the user has sent mail to this address (in the indexed window).
    pub fn knows_address(&self, address: &str) -> Result<bool> {
        let q = TermQuery::new(
            Term::from_field_text(self.fields.addr, &address.trim().to_ascii_lowercase()),
            IndexRecordOption::Basic,
        );
        Ok(self.reader.searcher().search(&q, &Count)? > 0)
    }

    /// The indexed headers of one message, if it is in the index.
    pub fn lookup(
        &self,
        account_id: &str,
        folder: &str,
        uid_validity: u32,
        uid: u32,
    ) -> Result<Option<Hit>> {
        let searcher = self.reader.searcher();
        let q = TermQuery::new(
            Term::from_field_text(
                self.fields.key,
                &message_key(account_id, folder, uid_validity, uid),
            ),
            IndexRecordOption::Basic,
        );
        let top = searcher.search(&q, &TopDocs::with_limit(1).order_by_score())?;
        match top.first() {
            Some((_, addr)) => Ok(Some(self.hit(&searcher, *addr)?)),
            None => Ok(None),
        }
    }

    fn hit(&self, searcher: &tantivy::Searcher, a: DocAddress) -> Result<Hit> {
        let f = self.fields;
        let doc: TantivyDocument = searcher.doc(a)?;
        let text = |field| {
            doc.get_first(field)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        };
        let num = |field| doc.get_first(field).and_then(|v| v.as_u64()).unwrap_or(0);
        Ok(Hit {
            account_id: text(f.account).unwrap_or_default(),
            folder: text(f.folder).unwrap_or_default(),
            uid_validity: num(f.uid_validity) as u32,
            uid: num(f.uid) as u32,
            date: doc.get_first(f.date).and_then(|v| v.as_i64()).unwrap_or(0),
            subject: text(f.subject).filter(|s| !s.is_empty()),
            from: text(f.from).filter(|s| !s.is_empty()),
        })
    }

    pub fn search(&self, q: &SearchQuery) -> Result<Vec<Hit>> {
        let f = self.fields;
        if q.accounts.is_empty() || q.limit == 0 {
            return Ok(Vec::new());
        }
        let mut must: Vec<(Occur, Box<dyn Query>)> = Vec::new();

        let text = q.text.trim();
        if !text.is_empty() {
            let mut parser =
                QueryParser::for_index(&self.index, vec![f.subject, f.from, f.to, f.body]);
            parser.set_conjunction_by_default();
            parser.set_field_boost(f.subject, 2.0);
            let (query, _errors) = parser.parse_query_lenient(text);
            must.push((Occur::Must, query));
        }
        if let Some(from) = q.from.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let mut parser = QueryParser::for_index(&self.index, vec![f.from]);
            parser.set_conjunction_by_default();
            let (query, _errors) = parser.parse_query_lenient(&escape(from));
            must.push((Occur::Must, query));
        }
        let accounts: Vec<(Occur, Box<dyn Query>)> = q
            .accounts
            .iter()
            .map(|a| {
                (
                    Occur::Should,
                    Box::new(TermQuery::new(
                        Term::from_field_text(f.account, a),
                        IndexRecordOption::Basic,
                    )) as Box<dyn Query>,
                )
            })
            .collect();
        must.push((Occur::Must, Box::new(BooleanQuery::new(accounts))));
        if let Some(folder) = &q.folder {
            must.push((
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(f.folder, folder),
                    IndexRecordOption::Basic,
                )),
            ));
        }
        if q.since.is_some() || q.until.is_some() {
            let lower = q.since.map_or(Bound::Unbounded, |t| {
                Bound::Included(Term::from_field_i64(f.date, t))
            });
            let upper = q.until.map_or(Bound::Unbounded, |t| {
                Bound::Excluded(Term::from_field_i64(f.date, t))
            });
            must.push((Occur::Must, Box::new(RangeQuery::new(lower, upper))));
        }
        if text.is_empty() && q.from.is_none() {
            must.push((Occur::Must, Box::new(AllQuery)));
        }
        let query = BooleanQuery::new(must);

        let searcher = self.reader.searcher();
        let addrs: Vec<DocAddress> = if q.newest_first || text.is_empty() {
            searcher
                .search(
                    &query,
                    &TopDocs::with_limit(q.limit).order_by_fast_field::<i64>("date", Order::Desc),
                )?
                .into_iter()
                .map(|(_, a)| a)
                .collect()
        } else {
            searcher
                .search(&query, &TopDocs::with_limit(q.limit).order_by_score())?
                .into_iter()
                .map(|(_, a)| a)
                .collect()
        };
        addrs.into_iter().map(|a| self.hit(&searcher, a)).collect()
    }
}

/// Quotes a value so query syntax in it (`:`, `-`, quotes) is taken literally.
fn escape(s: &str) -> String {
    format!("\"{}\"", s.replace(['"', '\\'], " "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(account: &str, uid: u32, date: i64, subject: &str, body: &str) -> IndexedMessage {
        IndexedMessage {
            account_id: account.into(),
            folder: "INBOX".into(),
            uid_validity: 1,
            uid,
            date,
            subject: subject.into(),
            from: "山田 太郎 <yamada@example.jp>".into(),
            to: "me@example.com".into(),
            body: body.into(),
            written_to: vec!["yamada@example.jp".into(), "me@example.com".into()],
        }
    }

    fn query(text: &str, accounts: &[&str]) -> SearchQuery {
        SearchQuery {
            text: text.into(),
            accounts: accounts.iter().map(|s| s.to_string()).collect(),
            limit: 10,
            ..Default::default()
        }
    }

    fn index() -> (SearchIndex, Arc<UserIndex>) {
        let s = SearchIndex::in_memory().unwrap();
        let u = s.user("u1").unwrap();
        u.write(|b| {
            b.add(&msg(
                "a",
                1,
                100,
                "請求書の送付について",
                "3月分の請求書をお送りします。",
            ))?;
            b.add(&msg(
                "a",
                2,
                200,
                "会議の日程",
                "来週の打ち合わせは東京本社で行います。",
            ))?;
            b.add(&msg(
                "b",
                3,
                300,
                "Invoice for March",
                "Please find the INVOICE attached.",
            ))?;
            Ok(())
        })
        .unwrap();
        (s, u)
    }

    fn uids(hits: &[Hit]) -> Vec<u32> {
        hits.iter().map(|h| h.uid).collect()
    }

    #[test]
    fn japanese_words_match_inside_sentences() {
        let (_s, u) = index();
        assert_eq!(uids(&u.search(&query("請求書", &["a", "b"])).unwrap()), [1]);
        assert_eq!(uids(&u.search(&query("打ち合わせ", &["a"])).unwrap()), [2]);
        assert_eq!(uids(&u.search(&query("東京", &["a"])).unwrap()), [2]);
        // Every word must match.
        assert!(u.search(&query("請求書 東京", &["a"])).unwrap().is_empty());
    }

    #[test]
    fn english_is_case_and_width_insensitive() {
        let (_s, u) = index();
        assert_eq!(uids(&u.search(&query("invoice", &["b"])).unwrap()), [3]);
        assert_eq!(
            uids(&u.search(&query("ＩＮＶＯＩＣＥ", &["b"])).unwrap()),
            [3]
        );
    }

    #[test]
    fn filters_by_account_date_and_sender() {
        let (_s, u) = index();
        // Only the accounts passed in are searched.
        assert!(u.search(&query("invoice", &["a"])).unwrap().is_empty());
        assert!(u.search(&query("invoice", &[])).unwrap().is_empty());

        let mut q = query("", &["a", "b"]);
        assert_eq!(uids(&u.search(&q).unwrap()), [3, 2, 1]);
        q.since = Some(150);
        q.until = Some(300);
        assert_eq!(uids(&u.search(&q).unwrap()), [2]);

        let mut q = query("", &["a", "b"]);
        q.from = Some("yamada@example.jp".into());
        assert_eq!(u.search(&q).unwrap().len(), 3);
        q.from = Some("山田".into());
        assert_eq!(u.search(&q).unwrap().len(), 3);
        q.from = Some("鈴木".into());
        assert!(u.search(&q).unwrap().is_empty());
    }

    #[test]
    fn query_syntax_errors_do_not_fail() {
        let (_s, u) = index();
        assert!(u.search(&query("請求書 AND (", &["a"])).is_ok());
        assert!(u.search(&query("\"unterminated", &["a"])).is_ok());
    }

    #[test]
    fn deletes_and_folder_uids() {
        let (_s, u) = index();
        let mut got = u.folder_uids("a", "INBOX").unwrap();
        got.sort();
        assert_eq!(got, [(1, 1), (1, 2)]);
        u.write(|b| {
            b.delete_message("a", "INBOX", 1, 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(u.folder_uids("a", "INBOX").unwrap(), [(1, 2)]);
        assert!(u.lookup("a", "INBOX", 1, 1).unwrap().is_none());
        assert_eq!(
            u.lookup("a", "INBOX", 1, 2)
                .unwrap()
                .unwrap()
                .subject
                .as_deref(),
            Some("会議の日程")
        );
        assert!(u.knows_address("YAMADA@example.jp").unwrap());
        assert!(!u.knows_address("stranger@example.com").unwrap());
        u.write(|b| {
            b.delete_account("a");
            Ok(())
        })
        .unwrap();
        assert_eq!(u.count_account("a").unwrap(), 0);
        assert_eq!(u.count_account("b").unwrap(), 1);
    }

    #[test]
    fn re_adding_replaces() {
        let (_s, u) = index();
        u.write(|b| b.add(&msg("a", 1, 100, "更新後", ""))).unwrap();
        assert_eq!(u.count_account("a").unwrap(), 2);
        assert_eq!(uids(&u.search(&query("更新", &["a"])).unwrap()), [1]);
    }

    #[test]
    fn users_are_separate_and_ids_are_checked() {
        let s = SearchIndex::in_memory().unwrap();
        let u1 = s.user("u1").unwrap();
        u1.write(|b| b.add(&msg("a", 1, 1, "secret", ""))).unwrap();
        let u2 = s.user("u2").unwrap();
        assert!(u2.search(&query("secret", &["a"])).unwrap().is_empty());
        assert!(s.user("../etc").is_err());
    }
}
