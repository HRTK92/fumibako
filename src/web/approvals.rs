//! The approval page: the user reviews a frozen action and approves it with a passkey.
//!
//! Only the owner, signed in, can see an approval. Approving needs a fresh passkey assertion
//! from that same user (not just the session), and the action then runs exactly as shown.

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::PublicKeyCredential;

use super::{current_user, error_page, format_time, login_page, render};
use crate::actions::{self, Pending, Target};
use crate::server::{Ceremony, ClientIp, Shared};
use crate::store::ApprovalStatus;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/approvals/{id}", get(page))
        .route("/approvals/{id}/start", post(start))
        .route("/approvals/{id}/finish", post(finish))
        .route("/approvals/{id}/reject", post(reject))
}

#[derive(Template)]
#[template(path = "approval.html")]
struct ApprovalPage<'a> {
    id: &'a str,
    kind: &'static str,
    open: bool,
    state_text: String,
    result: Option<String>,
    expires: String,
    reasons: Vec<String>,
    // send
    from: String,
    to: String,
    cc: String,
    bcc: String,
    subject: String,
    body: String,
    // trash / delete
    targets: Vec<Target>,
}

fn api_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn page(State(state): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return login_page(&format!("/approvals/{id}"));
    };
    let not_found = || {
        error_page(
            StatusCode::NOT_FOUND,
            "この承認リクエストは見つかりません。",
        )
    };
    let Ok(Some(approval)) = state.store.approval(&user.id, &id) else {
        return not_found();
    };
    let Ok(pending) = actions::read_approval(&state, &approval) else {
        return not_found();
    };
    let open = approval.is_open();
    let state_text = match approval.status {
        ApprovalStatus::Pending if open => "承認を待っています。",
        ApprovalStatus::Pending => "期限が切れました。もう一度 Claude に頼んでください。",
        ApprovalStatus::Running => "実行中です。",
        ApprovalStatus::Done => "実行しました。",
        ApprovalStatus::Failed => "実行できませんでした。",
        ApprovalStatus::Rejected => "拒否しました。",
    }
    .to_owned();
    let mut p = ApprovalPage {
        id: &id,
        kind: "",
        open,
        state_text,
        result: approval.result.clone(),
        expires: format_time(approval.expires_at),
        reasons: Vec::new(),
        from: String::new(),
        to: String::new(),
        cc: String::new(),
        bcc: String::new(),
        subject: String::new(),
        body: String::new(),
        targets: Vec::new(),
    };
    match pending {
        Pending::Send {
            content, reasons, ..
        } => {
            p.kind = "send";
            p.reasons = reasons;
            p.from = content.from;
            p.to = content.to.join(", ");
            p.cc = content.cc.join(", ");
            p.bcc = content.bcc.join(", ");
            p.subject = content.subject;
            p.body = content.body;
        }
        Pending::Trash { targets } => {
            p.kind = "trash";
            p.targets = targets;
        }
        Pending::Delete { targets } => {
            p.kind = "delete";
            p.targets = targets;
        }
    }
    render(p)
}

async fn start(
    State(state): State<Shared>,
    headers: HeaderMap,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> Response {
    if !state.limiter.check(ip, "approve", 20) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let Some(user) = current_user(&state, &headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "ログインしてください。");
    };
    match state.store.approval(&user.id, &id) {
        Ok(Some(a)) if a.is_open() => {}
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "この承認リクエストは期限切れか、処理済みです。",
            );
        }
    }
    match state.webauthn.start_discoverable_authentication() {
        Ok((mut options, auth)) => {
            options.mediation = None;
            let ceremony = state.ceremonies.insert(Ceremony::Approval {
                auth,
                user_id: user.id,
                approval_id: id,
            });
            Json(json!({ "ceremony": ceremony, "options": options })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "starting approval authentication");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

#[derive(Deserialize)]
struct Finish {
    ceremony: String,
    credential: PublicKeyCredential,
}

async fn finish(
    State(state): State<Shared>,
    headers: HeaderMap,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
    Json(body): Json<Finish>,
) -> Response {
    if !state.limiter.check(ip, "approve", 20) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let Some(user) = current_user(&state, &headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "ログインしてください。");
    };
    let failed = || api_error(StatusCode::UNAUTHORIZED, "パスキーを確認できませんでした。");
    let Some(Ceremony::Approval {
        auth,
        user_id,
        approval_id,
    }) = state.ceremonies.take(&body.ceremony)
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "期限が切れました。もう一度お試しください。",
        );
    };
    // The ceremony must belong to this user and this approval.
    if user_id != user.id || approval_id != id {
        return failed();
    }
    let Ok((user_uuid, cred_id)) = state
        .webauthn
        .identify_discoverable_authentication(&body.credential)
    else {
        return failed();
    };
    // The passkey must be the signed-in user's own.
    if user_uuid.to_string() != user.id {
        return failed();
    }
    let Ok(Some(mut passkey)) = state.store.passkey(&user.id, cred_id) else {
        return failed();
    };
    let result =
        match state
            .webauthn
            .finish_discoverable_authentication_v2(&body.credential, auth, &passkey)
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, user = %user.id, "approval passkey check failed");
                return failed();
            }
        };
    if !result.user_verified() {
        return failed();
    }
    passkey.update_credential(&result);
    if let Err(e) = state.store.update_passkey(&user.id, &passkey) {
        tracing::warn!(error = %e, "updating passkey");
    }
    tracing::info!(user = %user.id, "approval confirmed with a passkey");
    match actions::execute_approval(&state, &user.id, &id).await {
        Ok(message) => Json(json!({ "ok": true, "message": message })).into_response(),
        Err(message) => Json(json!({ "ok": false, "message": message })).into_response(),
    }
}

async fn reject(
    State(state): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return Redirect::to("/").into_response();
    };
    match state.store.reject_approval(&user.id, &id) {
        Ok(true) => {
            let _ = state
                .store
                .audit(&user.id, "approval", None, 1, "rejected", None);
        }
        Ok(false) => {}
        Err(e) => tracing::error!(error = %e, "rejecting approval"),
    }
    Redirect::to(&format!("/approvals/{id}")).into_response()
}
