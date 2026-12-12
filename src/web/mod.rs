//! User-facing pages and what they share (templates, sessions, formatting).
//!
//! - `pages`: account page, login page, invites
//! - `passkey`: passkey registration and login (JSON API called from the browser)
//! - `accounts`: adding and deleting mail accounts, connecting Outlook.com

pub mod accounts;
mod pages;
mod passkey;

use askama::Template;
use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;

use crate::server::{PendingAuthorization, SESSION_TTL, Shared};
use crate::store::User;

pub fn routes() -> Router<Shared> {
    Router::new()
        .merge(pages::routes())
        .merge(passkey::routes())
        .route("/static/app.css", get(css))
        .route("/static/webauthn.js", get(js))
}

// ---- Templates ----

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
#[template(path = "consent.html")]
struct ConsentPage<'a> {
    user_name: &'a str,
    client_name: &'a str,
    client_host: String,
    redirect_host: String,
    req: &'a str,
}

pub(crate) fn render(t: impl Template) -> Response {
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
    static_file(
        "text/css; charset=utf-8",
        include_str!("../../static/app.css"),
    )
}

async fn js() -> Response {
    static_file(
        "text/javascript; charset=utf-8",
        include_str!("../../static/webauthn.js"),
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

// ---- Sessions ----

pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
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

pub(crate) fn session_cookie(state: &Shared, value: &str, max_age: i64) -> HeaderValue {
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

pub(crate) fn start_session(state: &Shared, user_id: &str) -> anyhow::Result<HeaderValue> {
    let tok = state.store.create_session(user_id, SESSION_TTL)?;
    Ok(session_cookie(state, &tok, SESSION_TTL))
}

/// Where to go after login. Only same-site relative paths are accepted (no open redirects).
pub(crate) fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') => n.to_owned(),
        _ => "/".to_owned(),
    }
}

/// Formats UNIX time as "YYYY-MM-DD HH:MM UTC".
pub fn format_time(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days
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
