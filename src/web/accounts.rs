//! Adding and deleting mail accounts, and connecting Outlook.com.

use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use crate::mail::accounts::{NewSecret, normalize_app_password, normalize_email};
use crate::mail::provider::{AuthMethod, Provider};
use crate::mail::{Credentials, Secret};
use crate::server::{ClientIp, OutlookPending, Shared};
use crate::web::{current_user, error_page};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/accounts/add", post(add_app_password_account))
        .route("/accounts/delete", post(delete_account))
        .route("/accounts/outlook/start", post(outlook_start))
        .route("/accounts/outlook/callback", get(outlook_callback))
}

#[derive(Deserialize)]
struct AddForm {
    provider: String,
    email: String,
    app_password: String,
}

impl Drop for AddForm {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.app_password);
    }
}

async fn add_app_password_account(
    State(state): State<Shared>,
    headers: HeaderMap,
    ClientIp(ip): ClientIp,
    Form(f): Form<AddForm>,
) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return Redirect::to("/").into_response();
    };
    if !state.limiter.check(ip, "account-add", 10) {
        return error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let provider = match f.provider.parse::<Provider>() {
        Ok(p) if p.endpoints().auth == AuthMethod::AppPassword => p,
        _ => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "サービスの指定が正しくありません。",
            );
        }
    };
    let email = match normalize_email(&f.email) {
        Ok(e) => e,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let password = match normalize_app_password(&f.app_password) {
        Ok(p) => p,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &e.to_string()),
    };

    // Before saving, check that the credentials actually log in.
    let creds = Credentials {
        username: email.clone(),
        secret: Secret::AppPassword(password.clone()),
    };
    if let Err(e) = state.verifier.verify(provider, &creds).await {
        tracing::info!(user = %user.id, %provider, error = %e, "account verification failed");
        return error_page(
            StatusCode::BAD_REQUEST,
            "ログインできませんでした。メールアドレスとアプリパスワードを確かめてください。\
             通常のパスワードではなく、アプリパスワードが必要です。",
        );
    }
    match state.accounts().save(
        &user.id,
        provider,
        &email,
        &NewSecret::AppPassword(password),
    ) {
        Ok(id) => {
            tracing::info!(user = %user.id, account = %id, %provider, "mail account added");
            crate::sync::spawn(&state, &user.id, &id);
            Redirect::to("/").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "saving mail account");
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

#[derive(Deserialize)]
struct IdForm {
    id: String,
}

async fn delete_account(
    State(state): State<Shared>,
    headers: HeaderMap,
    Form(f): Form<IdForm>,
) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return Redirect::to("/").into_response();
    };
    match state.accounts().delete(&user.id, &f.id) {
        Ok(true) => {
            forget_account(&state, &user.id, &f.id);
            tracing::info!(user = %user.id, account = %f.id, "mail account removed");
            Redirect::to("/").into_response()
        }
        Ok(false) => Redirect::to("/").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "deleting mail account");
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

async fn outlook_start(
    State(state): State<Shared>,
    headers: HeaderMap,
    ClientIp(ip): ClientIp,
) -> Response {
    let Some(user) = current_user(&state, &headers) else {
        return Redirect::to("/").into_response();
    };
    let Some(outlook) = &state.outlook else {
        return error_page(
            StatusCode::NOT_FOUND,
            "Outlook.com の連携はこのサーバーでは設定されていません。",
        );
    };
    if !state.limiter.check(ip, "account-add", 10) {
        return error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "しばらく待ってからやり直してください。",
        );
    }
    let verifier = crate::auth::token::generate();
    let st = state.outlook_pending.insert(OutlookPending {
        user_id: user.id,
        verifier: verifier.clone(),
    });
    Redirect::to(outlook.authorize_redirect(&st, &verifier, None).as_str()).into_response()
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn outlook_callback(
    State(state): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(outlook) = &state.outlook else {
        return error_page(
            StatusCode::NOT_FOUND,
            "Outlook.com の連携はこのサーバーでは設定されていません。",
        );
    };
    // state is single-use, and must have been started by the signed-in user.
    let Some(pending) = q
        .state
        .as_deref()
        .and_then(|s| state.outlook_pending.take(s))
    else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "連携の期限が切れました。もう一度お試しください。",
        );
    };
    let Some(user) = current_user(&state, &headers).filter(|u| u.id == pending.user_id) else {
        return error_page(
            StatusCode::UNAUTHORIZED,
            "ログインし直してから、もう一度お試しください。",
        );
    };
    if let Some(err) = &q.error {
        tracing::info!(user = %user.id, error = %err, desc = ?q.error_description, "Outlook authorization declined");
        return error_page(
            StatusCode::BAD_REQUEST,
            "Microsoft での許可が得られませんでした。",
        );
    }
    let Some(code) = q.code.as_deref() else {
        return error_page(StatusCode::BAD_REQUEST, "Microsoft からの応答が不正です。");
    };
    let tokens = match outlook.exchange_code(code, &pending.verifier).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(user = %user.id, error = %e, "Outlook code exchange failed");
            return error_page(
                StatusCode::BAD_GATEWAY,
                "Microsoft からトークンを受け取れませんでした。",
            );
        }
    };
    let (Some(email), Some(refresh)) = (tokens.email.as_deref(), tokens.refresh_token.clone())
    else {
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Microsoft からメールアドレスかリフレッシュトークンを受け取れませんでした。",
        );
    };
    let Ok(email) = normalize_email(email) else {
        return error_page(
            StatusCode::BAD_GATEWAY,
            "Microsoft から受け取ったメールアドレスが不正です。",
        );
    };
    let creds = Credentials {
        username: email.clone(),
        secret: Secret::AccessToken(tokens.access_token.clone()),
    };
    if let Err(e) = state.verifier.verify(Provider::Outlook, &creds).await {
        tracing::warn!(user = %user.id, error = %e, "Outlook IMAP verification failed");
        return error_page(
            StatusCode::BAD_GATEWAY,
            "IMAP でログインできませんでした。Outlook.com の設定で IMAP が有効か確かめてください。",
        );
    }
    let accounts = state.accounts();
    match accounts.save(
        &user.id,
        Provider::Outlook,
        &email,
        &NewSecret::OAuthRefresh(refresh),
    ) {
        Ok(id) => {
            state
                .access_tokens
                .put(&id, tokens.access_token, tokens.expires_in);
            tracing::info!(user = %user.id, account = %id, "Outlook account connected");
            crate::sync::spawn(&state, &user.id, &id);
            Redirect::to("/").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "saving Outlook account");
            error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部エラーが起きました。",
            )
        }
    }
}

/// Drops a removed account's messages from the search index and the body cache.
pub(crate) fn forget_account(state: &crate::server::AppState, user_id: &str, account_id: &str) {
    let index = state.search.user(user_id).and_then(|u| {
        u.write(|b| {
            b.delete_account(account_id);
            Ok(())
        })
    });
    if let Err(e) = index {
        tracing::warn!(error = %e, "removing an account from the index");
    }
    if let Err(e) = state.bodies.remove_account(user_id, account_id) {
        tracing::warn!(error = %e, "removing an account from the body cache");
    }
}
