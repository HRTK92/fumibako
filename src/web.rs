//! 利用者向けの画面と、パスキーの登録・ログイン。
//!
//! ログインはパスキーだけ。ユーザー名を入れずにログインできるよう、登録時に
//! 端末へ保存される（discoverable）パスキーを求める。

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential, Uuid};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::server::{Ceremony, ClientIp, PendingAuthorization, SESSION_TTL, Shared};
use crate::store::{Invite, User};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/", get(home))
        .route("/login", get(login))
        .route("/logout", post(logout))
        .route("/invite/{token}", get(invite))
        .route("/webauthn/login/start", post(login_start))
        .route("/webauthn/login/finish", post(login_finish))
        .route("/webauthn/register/start", post(register_start))
        .route("/webauthn/register/finish", post(register_finish))
        .route("/account/passkeys/delete", post(delete_passkey))
        .route("/account/grants/revoke", post(revoke_grant))
        .route("/static/app.css", get(css))
        .route("/static/webauthn.js", get(js))
}

// ---- テンプレート ----

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage<'a> {
    title: &'a str,
    message: &'a str,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage<'a> {
    next: &'a str,
}

#[derive(Template)]
#[template(path = "register.html")]
struct RegisterPage<'a> {
    token: &'a str,
    display_name: &'a str,
    recovery: bool,
}

#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentPage<'a> {
    user_name: &'a str,
    client_name: &'a str,
    client_host: String,
    redirect_host: String,
    req: &'a str,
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

/// 画面に出すサービス名。
pub fn service_label(provider: &str) -> &'static str {
    match provider {
        "gmail" => "Gmail",
        "icloud" => "iCloud",
        "outlook" => "Outlook.com",
        _ => "不明",
    }
}

fn render(t: impl Template) -> Response {
    match t.render() {
        Ok(html) => {
            let mut resp = Html(html).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => {
            tracing::error!(error = %e, "rendering template");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub fn error_page(status: StatusCode, message: &str) -> Response {
    let mut resp = render(MessagePage {
        title: "エラー",
        message,
    });
    *resp.status_mut() = status;
    resp
}

pub fn login_page(next: &str) -> Response {
    render(LoginPage { next })
}

pub fn consent_page(user: &User, p: &PendingAuthorization, req: &str) -> Response {
    let host = |u: &str| {
        url::Url::parse(u)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default()
    };
    render(ConsentPage {
        user_name: &user.display_name,
        client_name: &p.client_name,
        client_host: host(&p.client_id),
        redirect_host: host(&p.redirect_uri),
        req,
    })
}

async fn css() -> Response {
    static_file("text/css; charset=utf-8", include_str!("../static/app.css"))
}

async fn js() -> Response {
    static_file(
        "text/javascript; charset=utf-8",
        include_str!("../static/webauthn.js"),
    )
}

fn static_file(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

// ---- セッション ----

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub fn current_user(state: &Shared, headers: &HeaderMap) -> Option<User> {
    let tok = cookie_value(headers, state.config.session_cookie_name())?;
    let user_id = state.store.session_user(tok).ok()??;
    state.store.user(&user_id).ok()?
}

fn session_cookie(state: &Shared, value: &str, max_age: i64) -> HeaderValue {
    let secure = if state.config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}",
        state.config.session_cookie_name()
    ))
    .expect("cookie is ASCII")
}

fn start_session(state: &Shared, user_id: &str) -> anyhow::Result<HeaderValue> {
    let tok = state.store.create_session(user_id, SESSION_TTL)?;
    Ok(session_cookie(state, &tok, SESSION_TTL))
}

/// ログイン後の戻り先。同じサイト内の相対パスだけを受け付ける（オープンリダイレクト対策）。
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') => n.to_owned(),
        _ => "/".to_owned(),
    }
}

// ---- 画面 ----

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

// ---- パスキー API ----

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
            // ライブラリは条件付きUI（自動入力）を指定するが、ボタンから開く通常の画面にする。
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
    // 署名カウンタなどを更新し、最終利用日時を記録する。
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
    /// 招待または復旧のトークン。ログイン中に追加するときは不要。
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
    // ユーザー名なしのログインに必要なので、端末に保存されるパスキーを必須にする。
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
            // 招待はここで1回だけ消費する。並行して使われたら片方は失敗する。
            match state.store.consume_invite(tok) {
                Ok(Some(_)) => {}
                _ => return api_error(StatusCode::BAD_REQUEST, "この招待リンクは使えません。"),
            }
        }
        None => {
            // 追加登録はログイン中の本人だけ。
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

// ---- アカウント管理 ----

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

/// UNIX時刻を「YYYY-MM-DD HH:MM UTC」にする。
pub fn format_time(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Howard Hinnant の civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_must_be_local() {
        assert_eq!(
            safe_next(Some("/authorize/consent?req=x")),
            "/authorize/consent?req=x"
        );
        for bad in ["//evil.example", "https://evil.example", "/\\evil", "evil"] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn time_format() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(1_797_066_000), "2026-12-12 09:00 UTC");
    }
}
