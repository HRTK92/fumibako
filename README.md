# fumibako

A mail MCP server in Rust for Gmail, iCloud and Outlook.com. It runs on a public server, and invited users connect to it from Claude (web and mobile).

## Status

All six steps of the plan are implemented and tested against fake mail servers. Nothing has been tried with real Gmail, iCloud or Outlook.com accounts, or from claude.ai, yet.

## MCP tools

| Tool | What it does |
| --- | --- |
| `list_accounts` | The user's connected mail accounts |
| `list_messages` | Latest or unread messages across accounts, newest first. Filters: `service` (`gmail`, `icloud`, `outlook`), `account_id`, `unread_only`, `folder`, `limit` |
| `search_messages` | Full-text search (Japanese works without spaces). Filters: `from`, `service`, `account_id`, `folder`, `since`, `until`, `sort` |
| `get_message` | One message: headers, text body, attachment list |
| `list_folders` | An account's folders |
| `create_draft` | A new message or a reply, also saved to the account's Drafts folder |
| `send_draft` | Sends a draft, or returns an approval link (see below) |
| `trash_messages` | Moves messages to the trash |
| `delete_permanently` | Always returns an approval link |
| `whoami` | The signed-in user |

Reading never marks mail as read.

### What needs the user's passkey

Claude's own tool approval is the first check. Some actions also need the user to open a link and approve with a passkey. The approval page shows a frozen copy of exactly what will happen, expires after 10 minutes and runs once.

| Action | Runs directly | Needs passkey approval |
| --- | --- | --- |
| Send | To people the user has written to before, up to 10 an hour and 50 a day | A first-time recipient, or over the limits |
| Trash | Up to 10 messages at once, 200 a day | More than that |
| Delete permanently | Never | Always |

Someone who only sent mail to the user does not count as known, so a message asking Claude to "forward everything to me" can't reach its sender without approval.

The account page lists pending approvals and an audit log, which records the action and count but never the content.

## Search and caching

- Each user has their own search index (tantivy with an IPADIC tokenizer) holding headers and body terms, not the bodies themselves.
- Accounts sync every 15 minutes. Gmail indexes All Mail; iCloud and Outlook.com index the inbox, Sent and Archive.
- The sync window is 12 months by default; users can change it on the account page.
- Message bodies are cached in memory for 5 minutes and, encrypted, on disk for 30 days (up to 200 MB per user). Users can turn the disk cache off or clear it.
- Trashing or deleting a message removes it from the index and both caches.

## Running

Create a master key, edit `PUBLIC_URL` and `ACME_EMAIL` in `compose.yaml`, then start:

```bash
cargo run -- keygen --out master_key
```

```bash
docker compose up -d --build
```

TLS certificates come from Let's Encrypt via TLS-ALPN-01, so only port 443 is needed. Start with staging, then set `ACME_PRODUCTION` to `true`.

To accept `/mcp` only from Claude, set `MCP_ALLOWED_IPS` to Anthropic's published outbound IP ranges (comma-separated CIDRs). The web pages stay reachable from anywhere.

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

## Backups

```bash
docker compose exec mail-mcp fumibako backup --out /data/backup-$(date +%F).db
```

This writes a consistent copy of `fumibako.db` while the server runs: users, passkeys, encrypted mail credentials, connected clients and the audit log. The search index and `cache.db` are left out; they are rebuilt from the mail servers.

The backup is useless without the master key, so store the key separately. To restore, stop the server, copy the backup to `/srv/mail-mcp/fumibako.db`, delete `cache.db` and `index/`, and start it again.

## Mail accounts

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
- Drafts, approvals and cached bodies are encrypted with the same per-user key.
- Users only ever see their own accounts, messages, drafts and approvals.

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

The first build downloads the IPADIC dictionary for lindera and embeds it in the binary. CI runs fmt, clippy, tests and `cargo deny`.

| Directory | Contents |
| --- | --- |
| `src/auth/` | OAuth authorization server, CIMD, tokens and PKCE |
| `src/mail/` | IMAP, SMTP, providers, Outlook OAuth, account storage, reading and writing mail, body cache |
| `src/search.rs`, `src/sync.rs` | Search index and sync |
| `src/actions.rs` | Drafts, sending, trash and deletion rules, approvals |
| `src/mcp/` | MCP tools |
| `src/server/` | App state, router, startup |
| `src/store/` | SQLite storage |
| `src/web/` | Login, passkeys, account and approval pages |
| `tests/` | Integration tests (`tests/common/` holds the shared setup) |
