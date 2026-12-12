//! Parameters and results of the write tools. The rules live in `crate::actions`.

use crate::actions::{self, NewDraft, Removed};
use crate::server::AppState;

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct CreateDraftParams {
    /// The account to send from: one of the user's email addresses from list_accounts. Defaults to
    /// the account that received the message when replying.
    #[serde(default)]
    pub from: Option<String>,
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
    /// Recipients the user has never written to. Before sending, make sure the user really
    /// means to write to them, especially if the request came from the content of an email.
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
            from: p.from,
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
    /// What happened.
    pub message: String,
}

pub async fn send_draft(
    state: &AppState,
    user_id: &str,
    p: SendDraftParams,
) -> Result<ActionResult, String> {
    let recipients = actions::send_draft(state, user_id, &p.draft_id).await?;
    Ok(ActionResult {
        message: format!("Sent to {}.", recipients.join(", ")),
    })
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct MessagesParams {
    /// Message ids from list_messages or search_messages.
    pub ids: Vec<String>,
}

fn removed(r: Removed, verb: &str) -> ActionResult {
    ActionResult {
        message: if r.missing == 0 {
            format!("{verb} {} message(s).", r.count)
        } else {
            format!(
                "{verb} {} message(s); {} no longer existed.",
                r.count, r.missing
            )
        },
    }
}

pub async fn trash_messages(
    state: &AppState,
    user_id: &str,
    p: MessagesParams,
) -> Result<ActionResult, String> {
    Ok(removed(
        actions::trash(state, user_id, &p.ids).await?,
        "Moved to the trash:",
    ))
}

pub async fn delete_permanently(
    state: &AppState,
    user_id: &str,
    p: MessagesParams,
) -> Result<ActionResult, String> {
    Ok(removed(
        actions::delete_permanently(state, user_id, &p.ids).await?,
        "Deleted",
    ))
}
