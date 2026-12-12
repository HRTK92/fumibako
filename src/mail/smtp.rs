//! Sending with SMTP. Port 465 is TLS from the start; port 587 requires STARTTLS.

use std::time::Duration;

use anyhow::{Context, Result};
use lettre::message::{Mailbox, Message, header::ContentType};
use lettre::transport::smtp::authentication::{Credentials as SmtpCreds, Mechanism};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use secrecy::ExposeSecret;

use super::{Credentials, Secret};
use crate::mail::provider::SmtpSecurity;

const TIMEOUT: Duration = Duration::from_secs(30);

pub fn transport(
    host: &str,
    port: u16,
    security: SmtpSecurity,
    creds: &Credentials,
) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    let builder = match security {
        // starttls_relay requires STARTTLS (not opportunistic).
        SmtpSecurity::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host),
        SmtpSecurity::ImplicitTls => AsyncSmtpTransport::<Tokio1Executor>::relay(host),
    }
    .with_context(|| format!("building SMTP transport for {host}"))?;

    let (secret, mechanism) = match &creds.secret {
        Secret::AppPassword(pw) => (pw, Mechanism::Plain),
        Secret::AccessToken(tok) => (tok, Mechanism::Xoauth2),
    };
    Ok(builder
        .port(port)
        .timeout(Some(TIMEOUT))
        .credentials(SmtpCreds::new(
            creds.username.clone(),
            secret.expose_secret().to_owned(),
        ))
        .authentication(vec![mechanism])
        .build())
}

/// Only checks connecting and authenticating. Sends nothing.
pub async fn check(transport: &AsyncSmtpTransport<Tokio1Executor>) -> Result<()> {
    let ok = transport
        .test_connection()
        .await
        .context("SMTP connection/authentication")?;
    anyhow::ensure!(ok, "SMTP server did not accept NOOP");
    Ok(())
}

/// Sends one plain-text test message.
pub async fn send_test(
    transport: &AsyncSmtpTransport<Tokio1Executor>,
    from: &str,
    to: &str,
) -> Result<()> {
    let from: Mailbox = from.parse().context("parsing From address")?;
    let to: Mailbox = to.parse().context("parsing To address")?;
    let msg = Message::builder()
        .from(from)
        .to(to)
        .subject("fumibako 接続テスト")
        .header(ContentType::TEXT_PLAIN)
        .body("fumibako の probe コマンドから送った接続テストです。\n".to_owned())
        .context("building test message")?;
    transport.send(msg).await.context("SMTP send")?;
    Ok(())
}
