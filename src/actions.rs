//! Write actions and the rules that guard them.
//!
//! | Action | Guard |
//! | --- | --- |
//! | Create a draft | none |
//! | Send to people the user has corresponded with | Claude's own tool approval, plus hourly and daily caps |
//! | Send to anyone new, or past a cap | passkey approval on the web page |
//! | Move a few messages to the trash | per-call and daily caps |
//! | Trash many at once, or delete permanently | passkey approval on the web page |
//!
//! An action waiting for approval is frozen: its content is encrypted into the approval row and
//! carried out exactly as shown, only once, and only within 10 minutes. The audit log records the
//! action and how many messages it touched, never their content.

use std::collections::BTreeMap;
use std::sync::Arc;

use mail_builder::MessageBuilder;
use serde::{Deserialize, Serialize};

use crate::auth::token::now;
use crate::crypto::aad;
use crate::mail::accounts::{data_key, normalize_email};
use crate::mail::cache::CacheKey;
use crate::mail::provider::Provider;
use crate::mail::writer::Special;
use crate::mcp::messages::{MessageRef, internal, load_message};
use crate::server::AppState;
use crate::store::{Approval, ApprovalStatus, MailAccount};

pub const DRAFT_TTL_SECS: i64 = 7 * 86_400;
pub const APPROVAL_TTL_SECS: i64 = 10 * 60;
pub const MAX_RECIPIENTS: usize = 20;
pub const MAX_SUBJECT_CHARS: usize = 500;
pub const MAX_BODY_CHARS: usize = 100_000;
pub const SENDS_PER_HOUR: i64 = 10;
pub const SENDS_PER_DAY: i64 = 50;
/// Trashing more than this many messages in one call needs approval.
pub const TRASH_WITHOUT_APPROVAL: usize = 10;
pub const TRASH_PER_DAY: i64 = 200;
pub const MAX_MESSAGES_PER_CALL: usize = 100;

/// The content of a draft. Frozen once stored.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DraftContent {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    /// Without angle brackets.
    pub message_id: String,
}

impl DraftContent {
    /// Every envelope recipient, once each.
    pub fn recipients(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .to
            .iter()
            .chain(&self.cc)
            .chain(&self.bcc)
            .cloned()
            .collect();
        all.sort();
        all.dedup();
        all
    }

    /// The RFC 5322 message. Bcc recipients are left out of the headers.
    pub fn render(&self, date: i64) -> anyhow::Result<Vec<u8>> {
        let mut b = MessageBuilder::new()
            .from(self.from.as_str())
            .subject(self.subject.as_str())
            .message_id(self.message_id.as_str())
            .date(date)
            .text_body(self.body.as_str());
        if !self.to.is_empty() {
            b = b.to(self.to.iter().map(String::as_str).collect::<Vec<_>>());
        }
        if !self.cc.is_empty() {
            b = b.cc(self.cc.iter().map(String::as_str).collect::<Vec<_>>());
        }
        if let Some(irt) = &self.in_reply_to {
            b = b.in_reply_to(irt.as_str());
        }
        if !self.references.is_empty() {
            b = b.references(
                self.references
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            );
        }
        Ok(b.write_to_vec()?)
    }
}

/// A message an approval acts on, with what the page shows about it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub id: String,
    pub account: String,
    pub subject: Option<String>,
    pub from: Option<String>,
}

/// What an approval will do. Stored encrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Pending {
    Send {
        draft_id: String,
        account_id: String,
        content: Box<DraftContent>,
        reasons: Vec<String>,
    },
    Trash {
        targets: Vec<Target>,
    },
    Delete {
        targets: Vec<Target>,
    },
}

impl Pending {
    fn kind(&self) -> &'static str {
        match self {
            Pending::Send { .. } => "send",
            Pending::Trash { .. } => "trash",
            Pending::Delete { .. } => "delete",
        }
    }
}

fn approval_url(state: &AppState, id: &str) -> String {
    format!("{}/approvals/{id}", state.config.issuer)
}

fn create_approval(state: &AppState, user_id: &str, pending: &Pending) -> Result<String, String> {
    let dek = data_key(&state.store, &state.master, user_id).map_err(internal)?;
    state
        .store
        .create_approval(user_id, pending.kind(), APPROVAL_TTL_SECS, |id| {
            let plain = zeroize::Zeroizing::new(serde_json::to_vec(pending)?);
            dek.seal(&aad::approval(user_id, id), &plain)
                .map_err(|e| anyhow::anyhow!("encrypting approval: {e}"))
        })
        .map_err(internal)
}

/// Decrypts an approval's frozen content.
pub fn read_approval(state: &AppState, approval: &Approval) -> Result<Pending, String> {
    let dek = data_key(&state.store, &state.master, &approval.user_id).map_err(internal)?;
    let plain = dek
        .open(
            &aad::approval(&approval.user_id, &approval.id),
            &approval.blob,
        )
        .map_err(internal)?;
    serde_json::from_slice(&plain).map_err(internal)
}

// ---- Drafts ----

#[derive(Debug, Clone, Default)]
pub struct NewDraft {
    pub account_id: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: Option<String>,
    pub body: String,
    /// A message id (from list_messages, search_messages) to reply to.
    pub reply_to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreatedDraft {
    pub draft_id: String,
    pub content: DraftContent,
    /// Recipients the user has never corresponded with; sending to them needs approval.
    pub new_recipients: Vec<String>,
    pub saved_to_drafts_folder: bool,
}

fn addresses(list: &[String], field: &str) -> Result<Vec<String>, String> {
    list.iter()
        .map(|a| normalize_email(a).map_err(|_| format!("{field}: invalid address {a:?}")))
        .collect()
}

pub async fn create_draft(
    state: &AppState,
    user_id: &str,
    d: NewDraft,
) -> Result<CreatedDraft, String> {
    let account = state
        .store
        .mail_account(user_id, &d.account_id)
        .map_err(internal)?
        .ok_or("account not found; use list_accounts to see the ids")?;
    let mut to = addresses(&d.to, "to")?;
    let cc = addresses(&d.cc, "cc")?;
    let bcc = addresses(&d.bcc, "bcc")?;
    let mut subject = d.subject.unwrap_or_default();
    let mut in_reply_to = None;
    let mut references = Vec::new();

    if let Some(id) = &d.reply_to {
        let r = MessageRef::parse(id).ok_or("invalid reply_to id")?;
        if state
            .store
            .mail_account(user_id, &r.account_id)
            .map_err(internal)?
            .is_none()
        {
            return Err(crate::mcp::messages::NOT_FOUND.into());
        }
        let (original, _) = load_message(state, user_id, &r).await?;
        if let Some(mid) = &original.message_id {
            in_reply_to = Some(mid.clone());
            references = original.references.clone();
            references.push(mid.clone());
            references.dedup();
        }
        if subject.trim().is_empty() {
            let s = original.subject.clone().unwrap_or_default();
            subject = if s.to_ascii_lowercase().starts_with("re:") {
                s
            } else {
                format!("Re: {s}")
            };
        }
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            // Reply-To wins over From, as mail clients do.
            let source = if original.reply_to.is_empty() {
                original.from.iter().cloned().collect::<Vec<_>>()
            } else {
                original.reply_to.clone()
            };
            to = source
                .iter()
                .filter_map(|a| crate::mail::reader::bare_address(a))
                .filter_map(|a| normalize_email(&a).ok())
                .collect();
        }
    }

    let content = DraftContent {
        from: account.email.clone(),
        to,
        cc,
        bcc,
        subject: subject.trim().to_owned(),
        body: d.body,
        in_reply_to,
        references,
        message_id: format!(
            "{}@{}",
            uuid::Uuid::new_v4(),
            account
                .email
                .split('@')
                .nth(1)
                .unwrap_or("fumibako.invalid")
        ),
    };
    validate(&content)?;

    let dek = data_key(&state.store, &state.master, user_id).map_err(internal)?;
    let draft_id = state
        .store
        .insert_draft(user_id, &account.id, DRAFT_TTL_SECS, |id| {
            let plain = zeroize::Zeroizing::new(serde_json::to_vec(&content)?);
            dek.seal(&aad::draft(user_id, id), &plain)
                .map_err(|e| anyhow::anyhow!("encrypting draft: {e}"))
        })
        .map_err(internal)?;

    // A copy in the Drafts folder lets the user see and edit it in their mail app.
    let saved = match save_draft_copy(state, user_id, &account, &content).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "saving a copy to Drafts");
            false
        }
    };
    state
        .store
        .audit(user_id, "draft", Some(&account.id), 1, "ok", None)
        .map_err(internal)?;
    Ok(CreatedDraft {
        draft_id,
        new_recipients: unknown_recipients(state, user_id, &content.recipients())?,
        content,
        saved_to_drafts_folder: saved,
    })
}

async fn save_draft_copy(
    state: &AppState,
    user_id: &str,
    account: &MailAccount,
    content: &DraftContent,
) -> anyhow::Result<()> {
    let (provider, creds) = state.accounts().credentials(user_id, &account.id).await?;
    let raw = content.render(now())?;
    state
        .writer
        .append(provider, &creds, Special::Drafts, &raw, "(\\Draft \\Seen)")
        .await
}

fn validate(c: &DraftContent) -> Result<(), String> {
    let n = c.recipients().len();
    if n == 0 {
        return Err("add at least one recipient".into());
    }
    if n > MAX_RECIPIENTS {
        return Err(format!("at most {MAX_RECIPIENTS} recipients"));
    }
    if c.subject.chars().any(char::is_control) {
        return Err("the subject must be one line".into());
    }
    if c.subject.chars().count() > MAX_SUBJECT_CHARS {
        return Err(format!(
            "the subject is longer than {MAX_SUBJECT_CHARS} characters"
        ));
    }
    if c.body.chars().count() > MAX_BODY_CHARS {
        return Err(format!(
            "the body is longer than {MAX_BODY_CHARS} characters"
        ));
    }
    Ok(())
}

/// Recipients that are neither the user's own addresses nor anyone found in their indexed mail.
pub fn unknown_recipients(
    state: &AppState,
    user_id: &str,
    recipients: &[String],
) -> Result<Vec<String>, String> {
    let own: Vec<String> = state
        .store
        .list_mail_accounts(user_id)
        .map_err(internal)?
        .into_iter()
        .map(|a| a.email)
        .collect();
    let index = state.search.user(user_id).map_err(internal)?;
    let mut out = Vec::new();
    for r in recipients {
        if own.contains(r) {
            continue;
        }
        if !index.knows_address(r).map_err(internal)? {
            out.push(r.clone());
        }
    }
    Ok(out)
}

fn load_draft(
    state: &AppState,
    user_id: &str,
    draft_id: &str,
) -> Result<(crate::store::StoredDraft, DraftContent), String> {
    let stored = state
        .store
        .draft(user_id, draft_id)
        .map_err(internal)?
        .ok_or("draft not found (drafts expire after 7 days)")?;
    let dek = data_key(&state.store, &state.master, user_id).map_err(internal)?;
    let plain = dek
        .open(&aad::draft(user_id, &stored.id), &stored.blob)
        .map_err(internal)?;
    let content = serde_json::from_slice(&plain).map_err(internal)?;
    Ok((stored, content))
}

// ---- Sending ----

#[derive(Debug, Clone, PartialEq)]
pub enum SendOutcome {
    Sent { recipients: Vec<String> },
    ApprovalRequired { url: String, reasons: Vec<String> },
}

pub async fn send_draft(
    state: &AppState,
    user_id: &str,
    draft_id: &str,
) -> Result<SendOutcome, String> {
    let (stored, content) = load_draft(state, user_id, draft_id)?;
    if stored.sent_at.is_some() {
        return Err("this draft has already been sent".into());
    }
    let mut reasons = Vec::new();
    let unknown = unknown_recipients(state, user_id, &content.recipients())?;
    if !unknown.is_empty() {
        reasons.push(format!(
            "first message to {} (no earlier mail with them)",
            unknown.join(", ")
        ));
    }
    let t = now();
    let hour = state
        .store
        .audit_count_since(user_id, "send", t - 3600)
        .map_err(internal)?;
    let day = state
        .store
        .audit_count_since(user_id, "send", t - 86_400)
        .map_err(internal)?;
    if hour >= SENDS_PER_HOUR {
        reasons.push(format!(
            "more than {SENDS_PER_HOUR} messages sent in the last hour"
        ));
    }
    if day >= SENDS_PER_DAY {
        reasons.push(format!("more than {SENDS_PER_DAY} messages sent today"));
    }
    if reasons.is_empty() {
        let recipients = send_now(state, user_id, &stored.id, &stored.account_id, &content).await?;
        return Ok(SendOutcome::Sent { recipients });
    }
    let pending = Pending::Send {
        draft_id: stored.id.clone(),
        account_id: stored.account_id.clone(),
        content: Box::new(content),
        reasons: reasons.clone(),
    };
    let id = create_approval(state, user_id, &pending)?;
    state
        .store
        .audit(
            user_id,
            "send",
            Some(&stored.account_id),
            1,
            "approval-requested",
            None,
        )
        .map_err(internal)?;
    Ok(SendOutcome::ApprovalRequired {
        url: approval_url(state, &id),
        reasons,
    })
}

async fn send_now(
    state: &AppState,
    user_id: &str,
    draft_id: &str,
    account_id: &str,
    content: &DraftContent,
) -> Result<Vec<String>, String> {
    if !state
        .store
        .mark_draft_sent(user_id, draft_id)
        .map_err(internal)?
    {
        return Err("this draft has already been sent".into());
    }
    let result = async {
        let account = state
            .store
            .mail_account(user_id, account_id)
            .map_err(internal)?
            .ok_or("the account of this draft was removed")?;
        let (provider, creds) = state
            .accounts()
            .credentials(user_id, &account.id)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let raw = content.render(now()).map_err(internal)?;
        let recipients = content.recipients();
        state
            .writer
            .send(provider, &creds, &account.email, &recipients, &raw)
            .await
            .map_err(|e| format!("sending failed: {e:#}"))?;
        // Gmail and Outlook.com file what goes through SMTP under Sent themselves; iCloud doesn't.
        if provider == Provider::ICloud
            && let Err(e) = state
                .writer
                .append(provider, &creds, Special::Sent, &raw, "(\\Seen)")
                .await
        {
            tracing::warn!(error = %e, "saving a copy to Sent");
        }
        if let Err(e) = state
            .writer
            .remove_copy(provider, &creds, Special::Drafts, &content.message_id)
            .await
        {
            tracing::warn!(error = %e, "removing the copy from Drafts");
        }
        Ok::<_, String>(recipients)
    }
    .await;
    match &result {
        Ok(r) => {
            let detail = format!("{} recipient(s)", r.len());
            state
                .store
                .audit(user_id, "send", Some(account_id), 1, "ok", Some(&detail))
                .map_err(internal)?;
        }
        Err(_) => {
            state
                .store
                .unmark_draft_sent(user_id, draft_id)
                .map_err(internal)?;
            state
                .store
                .audit(user_id, "send", Some(account_id), 1, "error", None)
                .map_err(internal)?;
        }
    }
    result
}

// ---- Trash and delete ----

#[derive(Debug, Clone, PartialEq)]
pub enum BulkOutcome {
    Done {
        count: usize,
        missing: usize,
    },
    ApprovalRequired {
        url: String,
        count: usize,
        reasons: Vec<String>,
    },
}

/// Parses ids and checks every account belongs to the user. Duplicates are dropped.
fn parse_targets(
    state: &AppState,
    user_id: &str,
    ids: &[String],
) -> Result<Vec<(MessageRef, MailAccount)>, String> {
    if ids.is_empty() {
        return Err("give at least one message id".into());
    }
    if ids.len() > MAX_MESSAGES_PER_CALL {
        return Err(format!("at most {MAX_MESSAGES_PER_CALL} messages per call"));
    }
    let accounts = state.store.list_mail_accounts(user_id).map_err(internal)?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for id in ids {
        let r = MessageRef::parse(id).ok_or_else(|| format!("invalid message id {id:?}"))?;
        let account = accounts
            .iter()
            .find(|a| a.id == r.account_id)
            .ok_or(crate::mcp::messages::NOT_FOUND)?;
        if seen.insert(r.encode()) {
            out.push((r, account.clone()));
        }
    }
    Ok(out)
}

fn describe(state: &AppState, user_id: &str, targets: &[(MessageRef, MailAccount)]) -> Vec<Target> {
    let index = state.search.user(user_id).ok();
    targets
        .iter()
        .map(|(r, a)| {
            let hit = index
                .as_ref()
                .and_then(|i| {
                    i.lookup(&r.account_id, &r.folder, r.uid_validity, r.uid)
                        .ok()
                })
                .flatten();
            Target {
                id: r.encode(),
                account: a.email.clone(),
                subject: hit.as_ref().and_then(|h| h.subject.clone()),
                from: hit.and_then(|h| h.from),
            }
        })
        .collect()
}

pub async fn trash(state: &AppState, user_id: &str, ids: &[String]) -> Result<BulkOutcome, String> {
    let targets = parse_targets(state, user_id, ids)?;
    let today = state
        .store
        .audit_count_since(user_id, "trash", now() - 86_400)
        .map_err(internal)?;
    let mut reasons = Vec::new();
    if targets.len() > TRASH_WITHOUT_APPROVAL {
        reasons.push(format!(
            "more than {TRASH_WITHOUT_APPROVAL} messages at once"
        ));
    }
    if today + targets.len() as i64 > TRASH_PER_DAY {
        reasons.push(format!("more than {TRASH_PER_DAY} messages trashed today"));
    }
    if reasons.is_empty() {
        let refs: Vec<MessageRef> = targets.into_iter().map(|(r, _)| r).collect();
        let (count, missing) = remove_messages(state, user_id, &refs, false).await?;
        return Ok(BulkOutcome::Done { count, missing });
    }
    let pending = Pending::Trash {
        targets: describe(state, user_id, &targets),
    };
    let id = create_approval(state, user_id, &pending)?;
    Ok(BulkOutcome::ApprovalRequired {
        url: approval_url(state, &id),
        count: targets.len(),
        reasons,
    })
}

/// Always needs approval.
pub async fn delete_permanently(
    state: &AppState,
    user_id: &str,
    ids: &[String],
) -> Result<BulkOutcome, String> {
    let targets = parse_targets(state, user_id, ids)?;
    let pending = Pending::Delete {
        targets: describe(state, user_id, &targets),
    };
    let id = create_approval(state, user_id, &pending)?;
    Ok(BulkOutcome::ApprovalRequired {
        url: approval_url(state, &id),
        count: targets.len(),
        reasons: vec!["permanent deletion can't be undone".into()],
    })
}

/// Trashes (or, with `permanent`, expunges) messages, then drops them from the index and the
/// caches. Returns (done, missing).
async fn remove_messages(
    state: &AppState,
    user_id: &str,
    refs: &[MessageRef],
    permanent: bool,
) -> Result<(usize, usize), String> {
    let action = if permanent { "delete" } else { "trash" };
    let mut groups: BTreeMap<(String, String, u32), Vec<u32>> = BTreeMap::new();
    for r in refs {
        groups
            .entry((r.account_id.clone(), r.folder.clone(), r.uid_validity))
            .or_default()
            .push(r.uid);
    }
    let index = state.search.user(user_id).map_err(internal)?;
    let (mut done, mut missing) = (0, 0);
    for ((account_id, folder, uid_validity), uids) in groups {
        // The approval may be older than an account removal.
        if state
            .store
            .mail_account(user_id, &account_id)
            .map_err(internal)?
            .is_none()
        {
            missing += uids.len();
            continue;
        }
        let (provider, creds) = state
            .accounts()
            .credentials(user_id, &account_id)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let result = if permanent {
            state
                .writer
                .expunge(provider, &creds, &folder, uid_validity, &uids)
                .await
        } else {
            state
                .writer
                .trash(provider, &creds, &folder, uid_validity, &uids)
                .await
        };
        let removed = match result {
            Ok(r) => r,
            Err(e) => {
                state
                    .store
                    .audit(
                        user_id,
                        action,
                        Some(&account_id),
                        uids.len() as i64,
                        "error",
                        None,
                    )
                    .map_err(internal)?;
                return Err(format!("{e:#}"));
            }
        };
        index
            .write(|b| {
                for uid in &removed {
                    b.delete_message(&account_id, &folder, uid_validity, *uid);
                }
                Ok(())
            })
            .map_err(internal)?;
        for uid in &removed {
            state
                .bodies
                .remove(&CacheKey {
                    user_id: user_id.to_owned(),
                    account_id: account_id.clone(),
                    folder: folder.clone(),
                    uid_validity,
                    uid: *uid,
                })
                .map_err(internal)?;
        }
        state
            .store
            .audit(
                user_id,
                action,
                Some(&account_id),
                removed.len() as i64,
                "ok",
                None,
            )
            .map_err(internal)?;
        done += removed.len();
        missing += uids.len() - removed.len();
    }
    Ok((done, missing))
}

// ---- Approvals ----

/// Carries out an approved action. Only the owner, only once, only before it expires.
pub async fn execute_approval(
    state: &Arc<AppState>,
    user_id: &str,
    approval_id: &str,
) -> Result<String, String> {
    let approval = state
        .store
        .approval(user_id, approval_id)
        .map_err(internal)?
        .ok_or("approval not found")?;
    let pending = read_approval(state, &approval)?;
    if !state
        .store
        .claim_approval(user_id, approval_id)
        .map_err(internal)?
    {
        return Err("this request has expired or was already handled".into());
    }
    let result = match &pending {
        Pending::Send {
            draft_id,
            account_id,
            content,
            ..
        } => send_now(state, user_id, draft_id, account_id, content)
            .await
            .map(|r| format!("Sent to {}.", r.join(", "))),
        Pending::Trash { targets } | Pending::Delete { targets } => {
            let permanent = matches!(pending, Pending::Delete { .. });
            let refs: Vec<MessageRef> = targets
                .iter()
                .filter_map(|t| MessageRef::parse(&t.id))
                .collect();
            remove_messages(state, user_id, &refs, permanent)
                .await
                .map(|(done, missing)| {
                    let verb = if permanent {
                        "Deleted"
                    } else {
                        "Moved to the trash"
                    };
                    if missing == 0 {
                        format!("{verb}: {done} message(s).")
                    } else {
                        format!("{verb}: {done} message(s). {missing} were already gone.")
                    }
                })
        }
    };
    let (status, text) = match &result {
        Ok(s) => (ApprovalStatus::Done, s.clone()),
        Err(e) => (ApprovalStatus::Failed, e.clone()),
    };
    state
        .store
        .finish_approval(user_id, approval_id, status, &text)
        .map_err(internal)?;
    state
        .store
        .audit(
            user_id,
            "approval",
            None,
            1,
            status.as_str(),
            Some(pending.kind()),
        )
        .map_err(internal)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_japanese_reply_without_bcc() {
        let c = DraftContent {
            from: "me@example.com".into(),
            to: vec!["you@example.com".into()],
            cc: vec![],
            bcc: vec!["hidden@example.com".into()],
            subject: "Re: お見積もりの件".into(),
            body: "ありがとうございます。\n来週伺います。".into(),
            in_reply_to: Some("orig@example.com".into()),
            references: vec!["first@example.com".into(), "orig@example.com".into()],
            message_id: "new@example.com".into(),
        };
        let raw = c.render(1_797_033_600).unwrap();
        let parsed = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some("Re: お見積もりの件"));
        assert_eq!(
            parsed.body_text(0).unwrap().trim(),
            "ありがとうございます。\n来週伺います。"
        );
        assert_eq!(parsed.message_id(), Some("new@example.com"));
        assert_eq!(parsed.in_reply_to().as_text(), Some("orig@example.com"));
        assert!(!String::from_utf8_lossy(&raw).contains("hidden@example.com"));
        assert_eq!(c.recipients(), ["hidden@example.com", "you@example.com"]);
    }

    #[test]
    fn validation() {
        let ok = DraftContent {
            to: vec!["a@example.com".into()],
            ..Default::default()
        };
        assert!(validate(&ok).is_ok());
        assert!(validate(&DraftContent::default()).is_err());
        let mut bad = ok.clone();
        bad.subject = "a\r\nBcc: x@example.com".into();
        assert!(validate(&bad).is_err());
        let mut many = ok.clone();
        many.to = (0..=MAX_RECIPIENTS)
            .map(|i| format!("u{i}@example.com"))
            .collect();
        assert!(validate(&many).is_err());
    }

    #[test]
    fn bare_addresses() {
        use crate::mail::reader::bare_address;
        assert_eq!(
            bare_address("山田 <Yamada@example.jp>").as_deref(),
            Some("yamada@example.jp")
        );
        assert_eq!(bare_address("a@b.c").as_deref(), Some("a@b.c"));
        assert_eq!(bare_address("no address"), None);
    }
}
