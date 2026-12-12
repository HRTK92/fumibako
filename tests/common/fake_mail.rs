//! An in-memory mail server standing in for IMAP and SMTP. Mailboxes are keyed by the login
//! user name (the email address).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, anyhow, bail};
use fumibako::mail::Credentials;
use fumibako::mail::imap::Folder;
use fumibako::mail::provider::Provider;
use fumibako::mail::reader::{
    FolderSnapshot, FullMessage, ListQuery, Listing, MailReader, MessageSummary,
};
use fumibako::mail::writer::{MailWriter, Special};
use futures::future::BoxFuture;

#[derive(Debug, Clone, Default)]
pub struct Msg {
    pub subject: String,
    pub from: String,
    pub to: Vec<String>,
    pub body: String,
    pub ts: i64,
    pub unread: bool,
    pub message_id: Option<String>,
}

impl Msg {
    pub fn new(subject: &str, from: &str, body: &str, ts: i64) -> Self {
        Self {
            subject: subject.into(),
            from: from.into(),
            to: vec![],
            body: body.into(),
            ts,
            unread: false,
            message_id: None,
        }
    }

    pub fn to(mut self, to: &[&str]) -> Self {
        self.to = to.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn message_id(mut self, id: &str) -> Self {
        self.message_id = Some(id.into());
        self
    }

    pub fn unread(mut self) -> Self {
        self.unread = true;
        self
    }

    fn full(&self) -> FullMessage {
        let bare = |a: &str| {
            a.rsplit_once('<')
                .map_or(a, |(_, r)| r.trim_end_matches('>'))
                .trim()
                .to_ascii_lowercase()
        };
        let mut participants: Vec<String> = std::iter::once(self.from.as_str())
            .chain(self.to.iter().map(String::as_str))
            .map(bare)
            .collect();
        participants.sort();
        participants.dedup();
        FullMessage {
            subject: Some(self.subject.clone()),
            from: Some(self.from.clone()),
            to: self.to.clone(),
            date: Some(format!("ts{}", self.ts)),
            timestamp: self.ts,
            message_id: self.message_id.clone(),
            participants,
            text: self.body.clone(),
            unread: self.unread,
            ..Default::default()
        }
    }
}

#[derive(Debug, Default)]
pub struct FakeFolder {
    pub special: Option<&'static str>,
    pub uid_validity: u32,
    pub next_uid: u32,
    pub messages: BTreeMap<u32, Msg>,
}

#[derive(Debug, Clone)]
pub struct Sent {
    pub from: String,
    pub recipients: Vec<String>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct World {
    pub boxes: HashMap<String, BTreeMap<String, FakeFolder>>,
    /// Logins that fail.
    pub broken: HashSet<String>,
    pub sent: Vec<Sent>,
    /// Single-message fetches (get_message going to IMAP).
    pub fetches: usize,
}

impl World {
    /// Adds a mailbox with INBOX, Sent, Drafts and Trash.
    pub fn add_mailbox(&mut self, email: &str) {
        let mut folders = BTreeMap::new();
        for (name, special) in [
            ("INBOX", None),
            ("Sent", Some("\\Sent")),
            ("Drafts", Some("\\Drafts")),
            ("Trash", Some("\\Trash")),
        ] {
            folders.insert(
                name.to_owned(),
                FakeFolder {
                    special,
                    uid_validity: 1,
                    next_uid: 1,
                    messages: BTreeMap::new(),
                },
            );
        }
        self.boxes.insert(email.to_owned(), folders);
    }

    pub fn deliver(&mut self, email: &str, folder: &str, m: Msg) -> u32 {
        let f = self
            .boxes
            .get_mut(email)
            .and_then(|b| b.get_mut(folder))
            .expect("mailbox and folder");
        let uid = f.next_uid;
        f.next_uid += 1;
        f.messages.insert(uid, m);
        uid
    }

    pub fn folder(&mut self, email: &str, folder: &str) -> &mut FakeFolder {
        self.boxes
            .get_mut(email)
            .and_then(|b| b.get_mut(folder))
            .expect("mailbox and folder")
    }

    fn mailbox(&mut self, creds: &Credentials) -> Result<&mut BTreeMap<String, FakeFolder>> {
        if self.broken.contains(&creds.username) {
            bail!("IMAP LOGIN failed: bad password");
        }
        self.boxes
            .get_mut(&creds.username)
            .ok_or_else(|| anyhow!("IMAP LOGIN failed: no such user"))
    }

    fn special(&mut self, creds: &Credentials, s: Special) -> Result<&mut FakeFolder> {
        let want = match s {
            Special::Drafts => "\\Drafts",
            Special::Sent => "\\Sent",
            Special::Trash => "\\Trash",
        };
        self.mailbox(creds)?
            .values_mut()
            .find(|f| f.special == Some(want))
            .ok_or_else(|| anyhow!("no {want} folder"))
    }
}

#[derive(Clone, Default)]
pub struct FakeMail(pub Arc<Mutex<World>>);

impl FakeMail {
    pub fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }
}

impl MailReader for FakeMail {
    fn folders<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
    ) -> BoxFuture<'a, Result<Vec<Folder>>> {
        Box::pin(async move {
            let mut w = self.world();
            Ok(w.mailbox(creds)?
                .iter()
                .map(|(name, f)| Folder {
                    name: name.clone(),
                    special_use: f.special.map(str::to_owned),
                    selectable: true,
                })
                .collect())
        })
    }

    fn list<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        q: &'a ListQuery,
    ) -> BoxFuture<'a, Result<Listing>> {
        Box::pin(async move {
            let mut w = self.world();
            let f = w
                .mailbox(creds)?
                .get(&q.folder)
                .ok_or_else(|| anyhow!("no folder {}", q.folder))?;
            let mut messages: Vec<MessageSummary> = f
                .messages
                .iter()
                .filter(|(_, m)| !q.unread_only || m.unread)
                .map(|(uid, m)| MessageSummary {
                    uid: *uid,
                    subject: Some(m.subject.clone()),
                    from: Some(m.from.clone()),
                    date: Some(format!("ts{}", m.ts)),
                    timestamp: m.ts,
                    unread: m.unread,
                    flagged: false,
                })
                .collect();
            messages.sort_by_key(|m| std::cmp::Reverse(m.timestamp));
            messages.truncate(q.limit as usize);
            Ok(Listing {
                uid_validity: f.uid_validity,
                total: f.messages.len() as u32,
                unread: f.messages.values().filter(|m| m.unread).count() as u32,
                messages,
            })
        })
    }

    fn fetch<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uid: u32,
    ) -> BoxFuture<'a, Result<Option<FullMessage>>> {
        Box::pin(async move {
            let mut w = self.world();
            w.fetches += 1;
            let f = w
                .mailbox(creds)?
                .get(folder)
                .ok_or_else(|| anyhow!("no folder {folder}"))?;
            if f.uid_validity != uid_validity {
                bail!("the folder was rebuilt on the server");
            }
            Ok(f.messages.get(&uid).map(Msg::full))
        })
    }

    fn snapshot<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        since: i64,
    ) -> BoxFuture<'a, Result<FolderSnapshot>> {
        Box::pin(async move {
            let mut w = self.world();
            let f = w
                .mailbox(creds)?
                .get(folder)
                .ok_or_else(|| anyhow!("no folder {folder}"))?;
            Ok(FolderSnapshot {
                uid_validity: f.uid_validity,
                uids: f
                    .messages
                    .iter()
                    .filter(|(_, m)| m.ts >= since)
                    .map(|(u, _)| *u)
                    .collect(),
            })
        })
    }

    fn fetch_many<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<(u32, FullMessage)>>> {
        Box::pin(async move {
            let mut w = self.world();
            let f = w
                .mailbox(creds)?
                .get(folder)
                .ok_or_else(|| anyhow!("no folder {folder}"))?;
            if f.uid_validity != uid_validity {
                return Ok(Vec::new());
            }
            Ok(uids
                .iter()
                .filter_map(|u| f.messages.get(u).map(|m| (*u, m.full())))
                .collect())
        })
    }
}

fn parse_raw(raw: &[u8]) -> Msg {
    let m = mail_parser::MessageParser::default().parse(raw).unwrap();
    let addr = |a: Option<&mail_parser::Address>| -> Vec<String> {
        a.map(|a| {
            a.iter()
                .filter_map(|x| x.address().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
    };
    Msg {
        subject: m.subject().unwrap_or_default().to_owned(),
        from: addr(m.from()).join(", "),
        to: addr(m.to()),
        body: m.body_text(0).map(|b| b.into_owned()).unwrap_or_default(),
        ts: fumibako::auth::token::now(),
        unread: false,
        message_id: m.message_id().map(str::to_owned),
    }
}

impl MailWriter for FakeMail {
    fn send<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        from: &'a str,
        recipients: &'a [String],
        raw: &'a [u8],
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut w = self.world();
            w.mailbox(creds)?;
            w.sent.push(Sent {
                from: from.to_owned(),
                recipients: recipients.to_vec(),
                raw: raw.to_vec(),
            });
            Ok(())
        })
    }

    fn append<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: Special,
        raw: &'a [u8],
        _flags: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut w = self.world();
            let f = w.special(creds, folder)?;
            let uid = f.next_uid;
            f.next_uid += 1;
            f.messages.insert(uid, parse_raw(raw));
            Ok(())
        })
    }

    fn remove_copy<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: Special,
        message_id: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut w = self.world();
            let f = w.special(creds, folder)?;
            f.messages
                .retain(|_, m| m.message_id.as_deref() != Some(message_id));
            Ok(())
        })
    }

    fn trash<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<u32>>> {
        Box::pin(async move {
            let mut w = self.world();
            let mailbox = w.mailbox(creds)?;
            let trash_name = mailbox
                .iter()
                .find(|(_, f)| f.special == Some("\\Trash"))
                .map(|(n, _)| n.clone())
                .ok_or_else(|| anyhow!("no trash"))?;
            if trash_name == folder {
                bail!("these messages are already in the trash; use delete_permanently");
            }
            let f = mailbox
                .get_mut(folder)
                .ok_or_else(|| anyhow!("no folder {folder}"))?;
            if f.uid_validity != uid_validity {
                bail!("the folder was rebuilt on the server");
            }
            let mut moved = Vec::new();
            let mut msgs = Vec::new();
            for uid in uids {
                if let Some(m) = f.messages.remove(uid) {
                    moved.push(*uid);
                    msgs.push(m);
                }
            }
            let trash = mailbox.get_mut(&trash_name).unwrap();
            for m in msgs {
                let uid = trash.next_uid;
                trash.next_uid += 1;
                trash.messages.insert(uid, m);
            }
            Ok(moved)
        })
    }

    fn expunge<'a>(
        &'a self,
        _p: Provider,
        creds: &'a Credentials,
        folder: &'a str,
        uid_validity: u32,
        uids: &'a [u32],
    ) -> BoxFuture<'a, Result<Vec<u32>>> {
        Box::pin(async move {
            let mut w = self.world();
            let f = w
                .mailbox(creds)?
                .get_mut(folder)
                .ok_or_else(|| anyhow!("no folder {folder}"))?;
            if f.uid_validity != uid_validity {
                bail!("the folder was rebuilt on the server");
            }
            Ok(uids
                .iter()
                .filter(|u| f.messages.remove(u).is_some())
                .copied()
                .collect())
        })
    }
}
