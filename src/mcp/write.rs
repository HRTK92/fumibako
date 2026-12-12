//! Parameters and results of the write tools. The rules live in `crate::actions`.

use crate::actions::{self, BulkOutcome, NewDraft, SendOutcome};
use crate::server::AppState;

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct CreateDraftParams {
    /// The account to send from (an id from list_accounts).
    pub account_id: String,
    /// Recipient addresses (plain addresses such as "name@example.com").
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    /// Defaults to "Re: <original subject>" when replying.
    #[serde(default)]
    pub subject: Option<String>,
    /// Plain text body.
    pub body: String,
    /// A message id (from list_messages or search_messages) to reply to. Threads the reply and,
    /// when no recipients are given, addresses it to the original sender.
    #[serde(default)]
    pub reply_to_id: Option<String>,
}

#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct DraftResult {
    /// Pass this to send_draft.
    pub draft_id: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    /// Recipients the user has never exchanged mail with. Sending to them needs the user's
    /// approval with a passkey.
    pub new_recipients: Vec<String>,
    /// Whether a copy was saved in the account's Drafts folder.
    pub saved_to_drafts_folder: bool,
}

pub async fn create_draft(
    state: &AppState,
    user_id: &str,
    p: CreateDraftParams,
) -> Result<DraftResult, String> {
    let d = actions::create_draft(
        state,
        user_id,
        NewDraft {
            account_id: p.account_id,
            to: p.to,
            cc: p.cc,
            bcc: p.bcc,
            subject: p.subject,
            body: p.body,
            reply_to: p.reply_to_id,
        },
    )
    .await?;
    Ok(DraftResult {
        draft_id: d.draft_id,
        from: d.content.from,
        to: d.content.to,
        cc: d.content.cc,
        bcc: d.content.bcc,
        subject: d.content.subject,
        new_recipients: d.new_recipients,
        saved_to_drafts_folder: d.saved_to_drafts_folder,
    })
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SendDraftParams {
    /// The id returned by create_draft.
    pub draft_id: String,
}

#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct ActionResult {
    /// "done" or "approval_required".
    pub status: String,
    /// What happened, or what the user has to do.
    pub message: String,
    /// For "approval_required": the page where the user reviews and approves with a passkey.
    /// Give this link to the user; the action runs only after they approve it there (within 10 minutes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

pub async fn send_draft(
    state: &AppState,
    user_id: &str,
    p: SendDraftParams,
) -> Result<ActionResult, String> {
    Ok(match actions::send_draft(state, user_id, &p.draft_id).await? {
        SendOutcome::Sent { recipients } => ActionResult {
            status: "done".into(),
            message: format!("Sent to {}.", recipients.join(", ")),
            approval_url: None,
            reasons: Vec::new(),
        },
        SendOutcome::ApprovalRequired { url, reasons } => ActionResult {
            status: "approval_required".into(),
            message: "Not sent yet. Ask the user to open the approval link, check the message and approve it with their passkey.".into(),
            approval_url: Some(url),
            reasons,
        },
    })
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct MessagesParams {
    /// Message ids from list_messages or search_messages (at most 100).
    pub ids: Vec<String>,
}

fn bulk(outcome: BulkOutcome, done_verb: &str) -> ActionResult {
    match outcome {
        BulkOutcome::Done { count, missing } => ActionResult {
            status: "done".into(),
            message: if missing == 0 {
                format!("{done_verb} {count} message(s).")
            } else {
                format!("{done_verb} {count} message(s); {missing} no longer existed.")
            },
            approval_url: None,
            reasons: Vec::new(),
        },
        BulkOutcome::ApprovalRequired {
            url,
            count,
            reasons,
        } => ActionResult {
            status: "approval_required".into(),
            message: format!(
                "Nothing changed yet. Ask the user to open the approval link, check the {count} message(s) and approve with their passkey."
            ),
            approval_url: Some(url),
            reasons,
        },
    }
}

pub async fn trash_messages(
    state: &AppState,
    user_id: &str,
    p: MessagesParams,
) -> Result<ActionResult, String> {
    Ok(bulk(
        actions::trash(state, user_id, &p.ids).await?,
        "Moved to the trash:",
    ))
}

pub async fn delete_permanently(
    state: &AppState,
    user_id: &str,
    p: MessagesParams,
) -> Result<ActionResult, String> {
    Ok(bulk(
        actions::delete_permanently(state, user_id, &p.ids).await?,
        "Deleted",
    ))
}
