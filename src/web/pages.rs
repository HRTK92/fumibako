//! Account page, login page, invites, and account management actions.

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use super::{
    cookie_value, current_user, error_page, format_time, login_page, render, safe_next,
    session_cookie,
};
use crate::server::Shared;
use crate::store::Invite;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/", get(home))
        .route("/login", get(login))
        .route("/logout", post(logout))
        .route("/invite/{token}", get(invite))
        .route("/account/passkeys/delete", post(delete_passkey))
        .route("/account/grants/revoke", post(revoke_grant))
}

#[derive(Template)]
#[template(path = "register.html")]
struct RegisterPage<'a> {
    token: &'a str,
    display_name: &'a str,
    recovery: bool,
}

struct PasskeyRow {
    id: String,
    label: String,
    created: String,
    last_used: String,
}

struct GrantRow {
    id: String,
    name: String,
    client_host: String,
    created: String,
    last_used: String,
}

struct MailAccountRow {
    id: String,
    service: &'static str,
    email: String,
    created: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountPage<'a> {
    user_name: &'a str,
    passkeys: Vec<PasskeyRow>,
    grants: Vec<GrantRow>,
    accounts: Vec<MailAccountRow>,
    outlook_enabled: bool,
}

/// Service name shown on pages.
pub fn service_label(provider: &str) -> &'static str {
    match provider {
        "gmail" => "Gmail",
        "icloud" => "iCloud",
        "outlook" => "Outlook.com",
        _ => "不明",
    }
}

// ---- Pages ----

async fn home(State(state): State<Shared>, headers: HeaderMap) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return login_page("/");
    };
    let passkeys = state.store.list_passkeys(&user.id).unwrap_or_default();
    let grants = state.store.list_grants(&user.id).unwrap_or_default();
    let accounts = state.store.list_mail_accounts(&user.id).unwrap_or_default();
    render(AccountPage {
        user_name: &user.display_name,
        outlook_enabled: state.outlook.is_some(),
        accounts: accounts
            .into_iter()
            .map(|a| MailAccountRow {
                id: a.id,
                service: service_label(&a.provider),
                email: a.email,
                created: format_time(a.created_at),
                error: a.last_error,
            })
            .collect(),
        passkeys: passkeys
            .into_iter()
            .map(|p| PasskeyRow {
                id: URL_SAFE_NO_PAD.encode(&p.cred_id),
                label: p.label,
                created: format_time(p.created_at),
                last_used: p.last_used_at.map_or("-".into(), format_time),
            })
            .collect(),
        grants: grants
            .into_iter()
            .map(|g| GrantRow {
                client_host: url::Url::parse(&g.client_id)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_default(),
                id: g.id,
                name: g.client_name,
                created: format_time(g.created_at),
                last_used: g.last_used_at.map_or("-".into(), format_time),
            })
            .collect(),
    })
}

#[derive(Deserialize)]
struct NextQuery {
    next: Option<String>,
}

async fn login(Query(q): Query<NextQuery>) -> Response {
    login_page(&safe_next(q.next.as_deref()))
}

async fn logout(State(state): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(tok) = cookie_value(&headers, state.config.session_cookie_name()) {
        let _ = state.store.delete_session(tok);
    }
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, "", 0));
    resp
}

async fn invite(State(state): State<Shared>, Path(token): Path<String>) -> Response {
    match state.store.peek_invite(&token) {
        Ok(Some(Invite::NewUser { display_name })) => render(RegisterPage {
            token: &token,
            display_name: &display_name,
            recovery: false,
        }),
        Ok(Some(Invite::Recovery { user_id })) => {
            let name = state
                .store
                .user(&user_id)
                .ok()
                .flatten()
                .map(|u| u.display_name)
                .unwrap_or_default();
            render(RegisterPage {
                token: &token,
                display_name: &name,
                recovery: true,
            })
        }
        Ok(None) => error_page(
            StatusCode::NOT_FOUND,
            "この招待リンクは使えません。期限切れか、すでに使われています。",
        ),
        Err(e) => {
            tracing::error!(error = %e, "loading invite");
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

// ---- Account management ----

#[derive(Deserialize)]
struct IdForm {
    id: String,
}

async fn delete_passkey(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(f): Form<IdForm>,
) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return Redirect::to("/").into_response();
    };
    let Ok(cred_id) = URL_SAFE_NO_PAD.decode(&f.id) else {
        return error_page(StatusCode::BAD_REQUEST, "不正な指定です。");
    };
    match state.store.delete_passkey(&user.id, &cred_id) {
        Ok(true) => Redirect::to("/").into_response(),
        Ok(false) => error_page(
            StatusCode::BAD_REQUEST,
            "最後のパスキーは削除できません。先に別のパスキーを追加してください。",
        ),
        Err(e) => {
            tracing::error!(error = %e, "deleting passkey");
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

async fn revoke_grant(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(f): Form<IdForm>,
) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return Redirect::to("/").into_response();
    };
    match state.store.revoke_grant(&user.id, &f.id) {
        Ok(_) => {
            tracing::info!(user = %user.id, grant = %f.id, "client revoked");
            Redirect::to("/").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "revoking grant");
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}
