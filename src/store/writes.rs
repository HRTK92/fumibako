//! Drafts, actions waiting for passkey approval, and the audit log.
//!
//! Draft and approval contents arrive already encrypted. The audit log records the action and the
//! number of messages, never message contents.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use super::Store;
use crate::auth::token::now;

#[derive(Debug, Clone)]
pub struct StoredDraft {
    pub id: String,
    pub user_id: String,
    pub account_id: String,
    pub blob: Vec<u8>,
    pub created_at: i64,
    pub sent_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    /// Approved and being carried out.
    Running,
    Done,
    Failed,
    Rejected,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "done" => Self::Done,
            "rejected" => Self::Rejected,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Approval {
    pub id: String,
    pub user_id: String,
    pub kind: String,
    pub blob: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub status: ApprovalStatus,
    pub result: Option<String>,
}

impl Approval {
    /// Pending and not expired.
    pub fn is_open(&self) -> bool {
        self.status == ApprovalStatus::Pending && self.expires_at > now()
    }
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub at: i64,
    pub action: String,
    pub account_id: Option<String>,
    pub count: i64,
    pub outcome: String,
    pub detail: Option<String>,
}

const APPROVAL_COLUMNS: &str = "id, user_id, kind, blob, created_at, expires_at, status, result";

fn approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Approval> {
    Ok(Approval {
        id: r.get(0)?,
        user_id: r.get(1)?,
        kind: r.get(2)?,
        blob: r.get(3)?,
        created_at: r.get(4)?,
        expires_at: r.get(5)?,
        status: ApprovalStatus::parse(&r.get::<_, String>(6)?),
        result: r.get(7)?,
    })
}

impl Store {
    // ---- Drafts ----

    /// Stores a draft. `encrypt` gets the draft ID (it goes into the AAD).
    pub fn insert_draft(
        &self,
        user_id: &str,
        account_id: &str,
        ttl_secs: i64,
        encrypt: impl FnOnce(&str) -> Result<Vec<u8>>,
    ) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let blob = encrypt(&id)?;
        let t = now();
        self.conn().execute(
            "INSERT INTO drafts (id, user_id, account_id, blob, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, user_id, account_id, blob, t, t + ttl_secs],
        )?;
        Ok(id)
    }

    /// The user's own draft, if it exists and hasn't expired.
    pub fn draft(&self, user_id: &str, id: &str) -> Result<Option<StoredDraft>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, user_id, account_id, blob, created_at, sent_at FROM drafts
                 WHERE id = ?1 AND user_id = ?2 AND expires_at > ?3",
                params![id, user_id, now()],
                |r| {
                    Ok(StoredDraft {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        account_id: r.get(2)?,
                        blob: r.get(3)?,
                        created_at: r.get(4)?,
                        sent_at: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    /// Marks a draft as sent. Returns false if it was already sent (so it is never sent twice).
    pub fn mark_draft_sent(&self, user_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE drafts SET sent_at = ?3 WHERE id = ?1 AND user_id = ?2 AND sent_at IS NULL",
            params![id, user_id, now()],
        )? == 1)
    }

    /// Undoes `mark_draft_sent` when sending failed.
    pub fn unmark_draft_sent(&self, user_id: &str, id: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE drafts SET sent_at = NULL WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
        )?;
        Ok(())
    }

    // ---- Approvals ----

    pub fn create_approval(
        &self,
        user_id: &str,
        kind: &str,
        ttl_secs: i64,
        encrypt: impl FnOnce(&str) -> Result<Vec<u8>>,
    ) -> Result<String> {
        let id = crate::auth::token::generate();
        let blob = encrypt(&id)?;
        let t = now();
        self.conn().execute(
            "INSERT INTO approvals (id, user_id, kind, blob, created_at, expires_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending')",
            params![id, user_id, kind, blob, t, t + ttl_secs],
        )?;
        Ok(id)
    }

    /// The user's own approval. None for anyone else's ID.
    pub fn approval(&self, user_id: &str, id: &str) -> Result<Option<Approval>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1 AND user_id = ?2"),
                params![id, user_id],
                approval_row,
            )
            .optional()?)
    }

    pub fn open_approvals(&self, user_id: &str) -> Result<Vec<Approval>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {APPROVAL_COLUMNS} FROM approvals
             WHERE user_id = ?1 AND status = 'pending' AND expires_at > ?2
             ORDER BY created_at DESC"
        ))?;
        let rows = stmt.query_map(params![user_id, now()], approval_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Moves a pending, unexpired approval to running. Only one caller can win.
    pub fn claim_approval(&self, user_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE approvals SET status = 'running', decided_at = ?3
             WHERE id = ?1 AND user_id = ?2 AND status = 'pending' AND expires_at > ?3",
            params![id, user_id, now()],
        )? == 1)
    }

    pub fn finish_approval(
        &self,
        user_id: &str,
        id: &str,
        status: ApprovalStatus,
        result: &str,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE approvals SET status = ?3, result = ?4 WHERE id = ?1 AND user_id = ?2",
            params![id, user_id, status.as_str(), result],
        )?;
        Ok(())
    }

    pub fn reject_approval(&self, user_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE approvals SET status = 'rejected', decided_at = ?3
             WHERE id = ?1 AND user_id = ?2 AND status = 'pending'",
            params![id, user_id, now()],
        )? == 1)
    }

    // ---- Audit log ----

    pub fn audit(
        &self,
        user_id: &str,
        action: &str,
        account_id: Option<&str>,
        count: i64,
        outcome: &str,
        detail: Option<&str>,
    ) -> Result<()> {
        self.conn().execute(
            "INSERT INTO audit_log (user_id, at, action, account_id, count, outcome, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![user_id, now(), action, account_id, count, outcome, detail],
        )?;
        Ok(())
    }

    pub fn audit_log(&self, user_id: &str, limit: u32) -> Result<Vec<AuditEntry>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT at, action, account_id, count, outcome, detail FROM audit_log
             WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![user_id, limit], |r| {
            Ok(AuditEntry {
                at: r.get(0)?,
                action: r.get(1)?,
                account_id: r.get(2)?,
                count: r.get(3)?,
                outcome: r.get(4)?,
                detail: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Sum of `count` for successful entries of `action` since `since`, for rate limits.
    pub fn audit_count_since(&self, user_id: &str, action: &str, since: i64) -> Result<i64> {
        Ok(self.conn().query_row(
            "SELECT COALESCE(SUM(count), 0) FROM audit_log
             WHERE user_id = ?1 AND action = ?2 AND at > ?3 AND outcome = 'ok'",
            params![user_id, action, since],
            |r| r.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        let s = Store::open_in_memory().unwrap();
        for u in ["u1", "u2"] {
            s.create_user(u, u, b"w").unwrap();
        }
        s
    }

    #[test]
    fn approval_is_claimed_once_and_only_by_owner() {
        let s = store();
        let id = s
            .create_approval("u1", "send", 600, |_| Ok(vec![1]))
            .unwrap();
        assert!(s.approval("u2", &id).unwrap().is_none());
        assert!(!s.claim_approval("u2", &id).unwrap());
        assert!(s.claim_approval("u1", &id).unwrap());
        assert!(!s.claim_approval("u1", &id).unwrap());
        assert!(!s.reject_approval("u1", &id).unwrap());
        s.finish_approval("u1", &id, ApprovalStatus::Done, "sent")
            .unwrap();
        assert_eq!(
            s.approval("u1", &id).unwrap().unwrap().status,
            ApprovalStatus::Done
        );
    }

    #[test]
    fn expired_approval_cannot_be_claimed() {
        let s = store();
        let id = s
            .create_approval("u1", "delete", -1, |_| Ok(vec![1]))
            .unwrap();
        assert!(!s.claim_approval("u1", &id).unwrap());
        assert!(s.open_approvals("u1").unwrap().is_empty());
    }

    #[test]
    fn audit_counts_only_successes() {
        let s = store();
        s.audit("u1", "send", None, 1, "ok", None).unwrap();
        s.audit("u1", "send", None, 1, "error", None).unwrap();
        s.audit("u1", "trash", None, 5, "ok", None).unwrap();
        s.audit("u2", "send", None, 1, "ok", None).unwrap();
        assert_eq!(s.audit_count_since("u1", "send", 0).unwrap(), 1);
        assert_eq!(s.audit_count_since("u1", "trash", 0).unwrap(), 5);
        assert_eq!(s.audit_log("u1", 10).unwrap().len(), 3);
    }
}
