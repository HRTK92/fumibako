//! `search_messages`: full-text search over the user's own index.

use std::sync::Arc;

use super::messages::{MAX_LIMIT, MessageRef, Service, internal, select_accounts};
use crate::search::SearchQuery;
use crate::server::AppState;
use crate::sync;

const DEFAULT_LIMIT: u32 = 20;

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct SearchParams {
    /// Words to look for in subject, sender, recipients and body. Japanese works without spaces
    /// between words. Every word must match. Leave empty to list by the other filters.
    #[serde(default)]
    pub query: String,
    /// Only messages from this sender (name or address).
    #[serde(default)]
    pub from: Option<String>,
    /// Only this service's accounts.
    #[serde(default)]
    pub service: Option<Service>,
    /// Only this account (an id from list_accounts).
    #[serde(default)]
    pub account_id: Option<String>,
    /// Only this folder.
    #[serde(default)]
    pub folder: Option<String>,
    /// Only messages on or after this date (YYYY-MM-DD, UTC).
    #[serde(default)]
    pub since: Option<String>,
    /// Only messages on or before this date (YYYY-MM-DD, UTC).
    #[serde(default)]
    pub until: Option<String>,
    /// "relevance" (default when there is a query) or "newest".
    #[serde(default)]
    pub sort: Option<String>,
    /// Default 20, at most 50.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct SearchResult {
    pub messages: Vec<SearchHit>,
    /// Sync state of each account searched. Mail newer than `last_synced` isn't searchable yet.
    pub accounts: Vec<SyncState>,
}

#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct SearchHit {
    /// Pass this to get_message.
    pub id: String,
    pub account_id: String,
    pub service: String,
    pub account: String,
    pub folder: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub date: String,
}

#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct SyncState {
    pub account_id: String,
    pub service: String,
    pub email: String,
    pub indexed: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_synced: Option<String>,
    /// Messages found but not indexed yet.
    pub pending: i64,
    pub syncing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn search_messages(
    state: &Arc<AppState>,
    user_id: &str,
    p: SearchParams,
) -> Result<SearchResult, String> {
    let accounts = select_accounts(state, user_id, p.service, p.account_id.as_deref())?;
    let parse = |s: &Option<String>, name: &str| -> Result<Option<i64>, String> {
        s.as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| crate::time::parse_date(s).ok_or_else(|| format!("{name} must be YYYY-MM-DD")))
            .transpose()
    };
    let since = parse(&p.since, "since")?;
    let until = parse(&p.until, "until")?.map(|t| t + 86_400);
    if let Some(folder) = &p.folder {
        super::messages::check_folder(folder)?;
    }
    if p.query.chars().count() > 500 {
        return Err("query is too long".into());
    }
    let newest_first = match p.sort.as_deref() {
        None | Some("relevance") => false,
        Some("newest") => true,
        Some(_) => return Err("sort must be \"relevance\" or \"newest\"".into()),
    };

    // Keep the index fresh without making the caller wait.
    for a in &accounts {
        if sync::is_stale(state, user_id, &a.id) {
            sync::spawn(state, user_id, &a.id);
        }
    }

    let index = state.search.user(user_id).map_err(internal)?;
    let hits = index
        .search(&SearchQuery {
            text: p.query.clone(),
            accounts: accounts.iter().map(|a| a.id.clone()).collect(),
            folder: p.folder.clone(),
            from: p.from.clone(),
            since,
            until,
            limit: p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize,
            newest_first,
        })
        .map_err(internal)?;

    let statuses = state.store.sync_statuses(user_id).map_err(internal)?;
    let syncing = state
        .syncing
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(SearchResult {
        messages: hits
            .into_iter()
            .filter_map(|h| {
                let a = accounts.iter().find(|a| a.id == h.account_id)?;
                Some(SearchHit {
                    id: MessageRef {
                        account_id: h.account_id.clone(),
                        uid_validity: h.uid_validity,
                        uid: h.uid,
                        folder: h.folder.clone(),
                    }
                    .encode(),
                    account_id: h.account_id,
                    service: a.provider.clone(),
                    account: a.email.clone(),
                    folder: h.folder,
                    subject: h.subject,
                    from: h.from,
                    date: crate::time::rfc3339(h.date),
                })
            })
            .collect(),
        accounts: accounts
            .iter()
            .map(|a| {
                let s = statuses.iter().find(|s| s.account_id == a.id);
                SyncState {
                    account_id: a.id.clone(),
                    service: a.provider.clone(),
                    email: a.email.clone(),
                    indexed: s.map_or(0, |s| s.indexed),
                    last_synced: s.and_then(|s| s.finished_at).map(crate::time::rfc3339),
                    pending: s.map_or(0, |s| s.pending),
                    syncing: syncing.contains(&a.id),
                    error: s.and_then(|s| s.error.clone()),
                }
            })
            .collect(),
    })
}
