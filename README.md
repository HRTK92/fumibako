# fumibako

A mail MCP server in Rust for Gmail, iCloud and Outlook.com. It runs on a public server, and invited users connect to it from Claude (web and mobile).

## Status

| Step | Scope | Status |
| --- | --- | --- |
| 1 | Mail connection check (IMAP and SMTP for all three providers) | `probe` command done; not yet tried with real accounts |
| 2 | Auth (passkeys, OAuth authorization server) | Done; not yet tried from claude.ai |
| 3 | Account management (invites, encrypted storage, Outlook) | Done; not yet tried with real accounts |
| 4 | Search and read (sync, tantivy, Japanese search, body cache) | `list_messages` and `get_message` done; sync and search not started |
| 5 | Write (drafts, send, delete, approval page) | Not started |
| 6 | Pre-release checks | Not started |

## MCP tools

| Tool | What it does |
| --- | --- |
| `list_accounts` | Lists the user's connected mail accounts |
| `list_messages` | Latest or unread messages, newest first, across accounts. Optional `service` (`gmail`, `icloud`, `outlook`), `account_id`, `unread_only`, `limit` (default 20, max 50) and `folder` (default `INBOX`). Also returns each account's unread count |
| `get_message` | Reads one message: headers, text body, attachment list. Optional `max_chars` (default 20000) |
| `whoami` | Shows the signed-in user |

Reading never marks mail as read (folders are opened with `EXAMINE` and fetched with `BODY.PEEK`). There is no sync yet: each call reads the mail servers directly.

## Running

Create a master key, edit `PUBLIC_URL` and `ACME_EMAIL` in `compose.yaml`, then start:

```bash
cargo run -- keygen --out master_key
```

```bash
docker compose up -d --build
```

TLS certificates come from Let's Encrypt via TLS-ALPN-01, so only port 443 is needed. Start with staging, then set `ACME_PRODUCTION` to `true`.

In Claude, add a custom connector with `https://<your-domain>/mcp`.

## Users

The admin issues a one-time invite link (valid for 72 hours) and hands it to the user, who registers a passkey with it:

```bash
docker compose exec mail-mcp fumibako invite --name "Alice"
```

Other admin commands:

```bash
docker compose exec mail-mcp fumibako users
```

```bash
docker compose exec mail-mcp fumibako recover --user <user-id>
```

```bash
docker compose exec mail-mcp fumibako delete-user --user <user-id> --confirm <user-id>
```

Users add mail accounts on their account page:

- Gmail and iCloud: email address and app password. The login is checked before saving.
- Outlook.com: the "Connect Outlook.com" button (OAuth with PKCE).

## Outlook.com setup (once, by the admin)

1. Register an app in Microsoft Entra for "Personal Microsoft accounts only".
2. Add the redirect URI `https://<your-domain>/accounts/outlook/callback` (platform: Web).
3. Create a client secret and save it to a file named `ms_client_secret`.
4. Set `MS_CLIENT_ID` and enable `MS_CLIENT_SECRET_FILE` in `compose.yaml`.

The Outlook button only appears when `MS_CLIENT_ID` is set. Whether personal accounts can still register apps without an Entra tenant is not yet confirmed.

## Security

- Login is passkey-only.
- fumibako is its own OAuth authorization server:
  - Clients register through CIMD only (no DCR), fetched from allowed hosts only and with SSRF protection.
  - PKCE S256 is required.
  - Access tokens are short-lived. Refresh tokens rotate on every use, and reusing an old one revokes the whole grant.
  - Only token hashes are stored.
- Mail credentials are encrypted with a per-user key (XChaCha20-Poly1305), which is wrapped by a master key kept outside the database.
- Users only ever see their own accounts and messages.

## Checking a mail connection

`probe` logs in over IMAP, lists folders and recent headers, then checks SMTP. Pass secrets through the environment:

```bash
read -rs FUMIBAKO_APP_PASSWORD && export FUMIBAKO_APP_PASSWORD
```

```bash
cargo run -- probe --provider gmail --user you@gmail.com
```

For Outlook.com, put an OAuth2 access token in `FUMIBAKO_ACCESS_TOKEN` instead.

## Development

```bash
cargo test
```

```bash
cargo clippy --all-targets -- -D warnings
```

Run locally without TLS (only when the public URL is localhost):

```bash
PUBLIC_URL=http://localhost:8080 DATA_DIR=./data MASTER_KEY_FILE=./master_key LISTEN=127.0.0.1:8080 cargo run -- serve --no-tls
```

CI runs fmt, clippy, tests and `cargo deny`.

| Directory | Contents |
| --- | --- |
| `src/auth/` | OAuth authorization server, CIMD, tokens and PKCE |
| `src/mail/` | IMAP, SMTP, providers, Outlook OAuth, account storage, reading mail |
| `src/mcp/` | MCP tools |
| `src/server/` | App state, router, startup |
| `src/store/` | SQLite storage |
| `src/web/` | Login, passkeys, account pages |
| `tests/` | Integration tests (`tests/common/` holds the shared setup) |
