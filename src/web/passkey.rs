//! Passkey registration and login, called as JSON from the browser's static/webauthn.js (built from web/src/webauthn.ts).
//!
//! Registration requires a discoverable passkey (stored on the device) so that login works
//! without a user name.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential, Uuid};
use webauthn_rs_proto::ResidentKeyRequirement;

use super::{current_user, safe_next, start_session};
use crate::server::{Ceremony, ClientIp, Shared};
use crate::store::Invite;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/webauthn/login/start", post(login_start))
        .route("/webauthn/login/finish", post(login_finish))
        .route("/webauthn/register/start", post(register_start))
        .route("/webauthn/register/finish", post(register_finish))
}

fn api_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn login_start(State(state): State<Shared>, ClientIp(ip): ClientIp) -> Response {
    if !state.limiter.check(ip, "login", 20) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    match state.webauthn.start_discoverable_authentication() {
        Ok((mut options, auth)) => {
            // The library asks for conditional UI (autofill); use the normal dialog opened by a button instead.
            options.mediation = None;
            let id = state.ceremonies.insert(Ceremony::Login(auth));
            Json(json!({ "ceremony": id, "options": options })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "starting authentication");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

#[derive(Deserialize)]
struct LoginFinish {
    ceremony: String,
    credential: PublicKeyCredential,
    next: Option<String>,
}

async fn login_finish(
    State(state): State<Shared>,
    ClientIp(ip): ClientIp,
    Json(body): Json<LoginFinish>,
) -> Response {
    if !state.limiter.check(ip, "login", 20) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let failed = || api_error(StatusCode::UNAUTHORIZED, "パスキーを確認できませんでした。");
    let Some(Ceremony::Login(auth)) = state.ceremonies.take(&body.ceremony) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "期限が切れました。もう一度お試しください。",
        );
    };
    let Ok((user_uuid, cred_id)) = state
        .webauthn
        .identify_discoverable_authentication(&body.credential)
    else {
        return failed();
    };
    let user_id = user_uuid.to_string();
    let Ok(Some(mut passkey)) = state.store.passkey(&user_id, cred_id) else {
        return failed();
    };
    let result =
        match state
            .webauthn
            .finish_discoverable_authentication_v2(&body.credential, auth, &passkey)
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, user = %user_id, "passkey authentication failed");
                return failed();
            }
        };
    // Update the signature counter and record when the passkey was last used.
    passkey.update_credential(&result);
    if let Err(e) = state.store.update_passkey(&user_id, &passkey) {
        tracing::warn!(error = %e, "updating passkey");
    }
    match start_session(&state, &user_id) {
        Ok(cookie) => {
            tracing::info!(user = %user_id, "signed in");
            let mut resp =
                Json(json!({ "redirect": safe_next(body.next.as_deref()) })).into_response();
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
            resp
        }
        Err(e) => {
            tracing::error!(error = %e, "creating session");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

#[derive(Deserialize)]
struct RegisterStart {
    /// Invite or recovery token. Not needed when adding a passkey while signed in.
    invite: Option<String>,
    label: Option<String>,
}

async fn register_start(
    State(state): State<Shared>,
    headers: HeaderMap,
    ClientIp(ip): ClientIp,
    Json(body): Json<RegisterStart>,
) -> Response {
    if !state.limiter.check(ip, "register", 10) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let (user_id, user_name, new_user_name, invite) = match &body.invite {
        Some(tok) => match state.store.peek_invite(tok) {
            Ok(Some(Invite::NewUser { display_name })) => (
                Uuid::new_v4(),
                display_name.clone(),
                Some(display_name),
                Some(tok.clone()),
            ),
            Ok(Some(Invite::Recovery { user_id })) => {
                let Ok(Some(u)) = state.store.user(&user_id) else {
                    return api_error(StatusCode::BAD_REQUEST, "ユーザーが見つかりません。");
                };
                let Ok(uuid) = Uuid::parse_str(&u.id) else {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "内部エラーが起きました。",
                    );
                };
                (uuid, u.display_name, None, Some(tok.clone()))
            }
            _ => return api_error(StatusCode::BAD_REQUEST, "この招待リンクは使えません。"),
        },
        None => {
            let Some(u) = current_user(&state, &headers) else {
                return api_error(StatusCode::UNAUTHORIZED, "ログインしてください。");
            };
            let Ok(uuid) = Uuid::parse_str(&u.id) else {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "内部エラーが起きました。",
                );
            };
            (uuid, u.display_name, None, None)
        }
    };
    let exclude: Vec<_> = state
        .store
        .user_passkeys(&user_id.to_string())
        .unwrap_or_default()
        .iter()
        .map(|p| p.cred_id().clone())
        .collect();
    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or("パスキー")
        .chars()
        .take(40)
        .collect::<String>();

    let (mut options, reg) = match state.webauthn.start_passkey_registration(
        user_id,
        &user_name,
        &user_name,
        Some(exclude),
    ) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "starting registration");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            );
        }
    };
    // Login without a user name needs passkeys stored on the device, so require them.
    if let Some(sel) = options.public_key.authenticator_selection.as_mut() {
        sel.resident_key = Some(ResidentKeyRequirement::Required);
        sel.require_resident_key = true;
    }
    let id = state.ceremonies.insert(Ceremony::Register {
        reg,
        user_id,
        invite,
        new_user_name,
        label,
    });
    Json(json!({ "ceremony": id, "options": options })).into_response()
}

#[derive(Deserialize)]
struct RegisterFinish {
    ceremony: String,
    credential: RegisterPublicKeyCredential,
}

async fn register_finish(
    State(state): State<Shared>,
    headers: HeaderMap,
    ClientIp(ip): ClientIp,
    Json(body): Json<RegisterFinish>,
) -> Response {
    if !state.limiter.check(ip, "register", 10) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let Some(Ceremony::Register {
        reg,
        user_id,
        invite,
        new_user_name,
        label,
    }) = state.ceremonies.take(&body.ceremony)
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "期限が切れました。もう一度お試しください。",
        );
    };
    let passkey = match state
        .webauthn
        .finish_passkey_registration(&body.credential, &reg)
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "passkey registration failed");
            return api_error(StatusCode::BAD_REQUEST, "パスキーを登録できませんでした。");
        }
    };
    let user_id = user_id.to_string();

    match &invite {
        Some(tok) => {
            // The invite is used up here, once. If used concurrently, one of them fails.
            match state.store.consume_invite(tok) {
                Ok(Some(_)) => {}
                _ => return api_error(StatusCode::BAD_REQUEST, "この招待リンクは使えません。"),
            }
        }
        None => {
            // Only the signed-in user can add a passkey.
            if current_user(&state, &headers).map(|u| u.id) != Some(user_id.clone()) {
                return api_error(StatusCode::UNAUTHORIZED, "ログインしてください。");
            }
        }
    }
    if let Some(name) = &new_user_name {
        let wrapped = match state.master.new_data_key(&user_id) {
            Ok((_, wrapped)) => wrapped,
            Err(e) => {
                tracing::error!(error = %e, "creating data key");
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "内部エラーが起きました。",
                );
            }
        };
        if let Err(e) = state.store.create_user(&user_id, name, &wrapped) {
            tracing::error!(error = %e, "creating user");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            );
        }
        tracing::info!(user = %user_id, "user registered");
    }
    if let Err(e) = state.store.add_passkey(&user_id, &passkey, &label) {
        tracing::error!(error = %e, "saving passkey");
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "このパスキーは登録済みかもしれません。",
        );
    }
    match start_session(&state, &user_id) {
        Ok(cookie) => {
            let mut resp = Json(json!({ "redirect": "/" })).into_response();
            resp.headers_mut().insert(header::SET_COOKIE, cookie);
            resp
        }
        Err(e) => {
            tracing::error!(error = %e, "creating session");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}
