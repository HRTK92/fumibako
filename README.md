# fumibako

Gmail、iCloud、Outlook.com をまとめて扱う Rust 製のメール MCP サーバーです。公開サーバーに置き、招待した複数のユーザーが Claude（Web・スマホ）から使うことを想定しています。

## 進み具合

開発プランの実装ステップに沿って進めます。

| ステップ | 内容 | 状態 |
| --- | --- | --- |
| 1 | メール接続の検証（3社の IMAP 取得と SMTP 送信） | `probe` コマンドを実装。実アカウントでの確認待ち |
| 2 | 認証（パスキー、OAuth 認可サーバー、ダミーツールで claude.ai から接続） | 実装済み。claude.ai からの接続確認待ち |
| 3 | アカウント管理（招待、暗号化保存、Outlook 連携） | 実装済み。実アカウントでの確認待ち |
| 4 | 検索と読み取り（同期、tantivy、日本語検索、本文キャッシュ） | 最新・未読の一覧と本文の読み取り（`list_messages`、`get_message`）を先に実装。同期と検索は未着手 |
| 5 | 書き込み（下書き、送信、削除、承認画面） | 未着手 |
| 6 | 公開前の確認 | 未着手 |

## ステップ1: 接続の確認

`probe` は IMAP でログインし、拡張機能、フォルダ一覧、指定フォルダの UIDVALIDITY と新しい順のヘッダーを表示します。続けて SMTP の接続と認証を確かめます。フォルダは `EXAMINE`（読み取り専用）で開き、ヘッダーは `BODY.PEEK` で読むので、既読状態は変わりません。

パスワードとトークンは、シェル履歴に残らないよう環境変数で渡します。

```bash
read -rs FUMIBAKO_APP_PASSWORD && export FUMIBAKO_APP_PASSWORD
```

```bash
cargo run -- probe --provider gmail --user you@gmail.com
```

```bash
cargo run -- probe --provider icloud --user you@icloud.com
```

Outlook.com は基本認証が使えないため、OAuth2 のアクセストークン（スコープ `https://outlook.office.com/IMAP.AccessAsUser.All` と `https://outlook.office.com/SMTP.Send`）を `FUMIBAKO_ACCESS_TOKEN` に入れます。トークンの取得はステップ3で実装します。

```bash
cargo run -- probe --provider outlook --user you@outlook.com
```

主なオプション:

- `--folder <名前>`: ヘッダーを読むフォルダ（既定は `INBOX`）
- `--limit <件数>`: 読むヘッダーの件数（既定は 5）
- `--send-to <アドレス>`: テストメールを 1 通送る（送信の確認）
- `--skip-smtp`: SMTP を確かめない
- `--json`: 結果を JSON で出す

| サービス | IMAP | SMTP | 認証 |
| --- | --- | --- | --- |
| Gmail | imap.gmail.com:993 | smtp.gmail.com:465（TLS） | アプリパスワード |
| iCloud | imap.mail.me.com:993 | smtp.mail.me.com:587（STARTTLS 必須） | アプリ用パスワード |
| Outlook.com | outlook.office365.com:993 | smtp-mail.outlook.com:587（STARTTLS 必須） | XOAUTH2 |

TLS は rustls（aws-lc-rs、ポスト量子の鍵交換に対応）と webpki-roots で行い、OS の証明書ストアには頼りません。

## ステップ2: 認証

サーバー自身が OAuth の認可サーバーになり、利用者はパスキーだけでログインします。MCP のツールは接続確認用の `whoami` だけです。

### 起動

```bash
cargo run -- keygen --out master_key
```

```bash
docker compose up -d --build
```

`compose.yaml` の `PUBLIC_URL` と `ACME_EMAIL` を書き換えてから起動します。証明書は Let's Encrypt から TLS-ALPN-01 で取るので、80 番は開けません。最初はステージング環境で証明書が取れることを確かめ、`ACME_PRODUCTION` を `true` にします。

### 利用者の招待

管理者がコンテナ内で招待リンクを発行し、本人に渡します。リンクは 1 回限りで、既定では 72 時間で失効します。

```bash
docker compose exec mail-mcp fumibako invite --name "花子"
```

利用者はリンクを開き、説明（E2EE ではないこと、など）を読んでパスキーを登録します。ログイン後のアカウント画面で 2 本目のパスキーを登録できます。パスキーをすべてなくした利用者には、復旧リンクを発行します。

```bash
docker compose exec mail-mcp fumibako users
```

```bash
docker compose exec mail-mcp fumibako recover --user <利用者ID>
```

### Claude からの接続

claude.ai の「設定 → コネクタ → カスタムコネクタを追加」で `https://<公開ドメイン>/mcp` を指定します。ブラウザで fumibako のログインと許可の画面が開き、許可すると `whoami` が使えるようになります。

### 実装していること

| 項目 | 内容 |
| --- | --- |
| メタデータ | `/.well-known/oauth-protected-resource`（RFC 9728）、`/.well-known/oauth-authorization-server`（RFC 8414） |
| 未認証の `/mcp` | 401 と `WWW-Authenticate: Bearer resource_metadata=...` |
| クライアント登録 | CIMD のみ（DCR は実装しない）。取得先は `CIMD_ALLOWED_HOSTS`（既定 `claude.ai,claude.com`）に限り、名前解決の結果が内部アドレスなら接続しない。リダイレクトは追わず、大きさと時間に上限がある |
| 認可 | PKCE S256 必須、`resource` を検証、応答に `iss` を付ける。同意画面で利用者が許可する |
| トークン | アクセストークンは 30 分、リフレッシュトークンは 30 日。どちらも不透明な値で、DB にはハッシュだけを置く。リフレッシュは毎回交換し、使用済みのものが来たら許可ごと失効させる。認可コードの再利用も同じ |
| 利用者の特定 | `/mcp` の入口でアクセストークンから決め、ツールには引数ではなくリクエストの拡張で渡す |
| パスキー | webauthn-rs。ユーザー検証を必須にし、端末に保存されるパスキー（discoverable）を求めるので、ユーザー名なしでログインできる |
| Web 画面 | アカウント画面でパスキーの追加・削除（最後の 1 本は消せない）と、接続中のクライアントの失効ができる |
| CSRF など | ブラウザからの POST は自分のオリジンからだけ受け付ける。セッションクッキーは `__Host-`・HttpOnly・SameSite=Lax。CSP で外部スクリプトとインラインスクリプトを禁止 |
| レート制限 | ログイン、パスキー登録、認可、トークン発行に IP ごとの上限 |
| MCP | rmcp 3 のステートレスな Streamable HTTP。`Host` ヘッダーを公開ドメインに限る |

### まだやっていないこと

- `/mcp` を Anthropic の送信元 IP に絞る設定
- claude.ai からの実際の接続確認。claude.ai の CIMD の URL が許可リストの外だった場合は、ログの `rejected client_id` に出る URL のホストを `CIMD_ALLOWED_HOSTS` に足す

## ステップ3: メールアカウントの管理

利用者はアカウント画面でメールアカウントを追加・削除します。MCP には `list_accounts`（接続中のアカウントの一覧）を足しました。

- Gmail と iCloud は、メールアドレスとアプリパスワードで追加します。保存する前に IMAP でログインできるか確かめ、通ったものだけ保存します。
- Outlook.com は「Outlook.com を接続」から Microsoft の画面で許可します（認可コード + PKCE）。リフレッシュトークンを保存し、アクセストークンはメモリにだけ置きます。Microsoft が新しいリフレッシュトークンを返したら保存し直し、失効していたら画面と `list_accounts` に「再接続が必要」と出します。
- 認証情報は利用者ごとのデータ鍵で暗号化します。AAD に利用者 ID とアカウント ID を入れるので、DB 上で暗号文を別の行へ移しても復号できません。
- 同じサービス・同じアドレスをもう一度追加すると、認証情報を置き換えます。

退会は管理者が CLI で行います。メールアカウントの認証情報、パスキー、接続中のクライアントも一緒に消えます。

```bash
docker compose exec mail-mcp fumibako delete-user --user <利用者ID> --confirm <利用者ID>
```

### Outlook.com 連携の準備（管理者が1回だけ）

1. Microsoft Entra 管理センターの「アプリの登録」で新しいアプリを登録します。サポートするアカウントの種類は「個人用 Microsoft アカウントのみ」にします。
2. リダイレクト URI にプラットフォーム「Web」で `https://<公開ドメイン>/accounts/outlook/callback` を登録します。
3. 「証明書とシークレット」でクライアントシークレットを作り、`ms_client_secret` というファイルに保存します。
4. `compose.yaml` の `MS_CLIENT_ID` にアプリケーション（クライアント）ID を入れ、`MS_CLIENT_SECRET_FILE` と secret の行を有効にします。

IMAP と SMTP のスコープ（`IMAP.AccessAsUser.All`、`SMTP.Send`）は、利用者が接続するときに同意を求めるので、API のアクセス許可を事前に足す必要はありません。個人の Microsoft アカウントだけでアプリを登録できるかは、まだ確かめていません（未決事項のまま）。

`MS_CLIENT_ID` を設定しなければ、Outlook.com のボタンは出ません。

## メールの読み取り（ステップ4の先行分）

同期や索引はまだなく、呼ばれるたびに IMAP で直接読みます。どちらのツールも EXAMINE と `BODY.PEEK` を使うので、既読にはなりません。

- `list_messages`: 最新、または未読のメールを新しい順に返します。ヘッダーだけで、本文は含みません。
  - `service`（`gmail`、`icloud`、`outlook`）や `account_id` で絞れます。省けば接続中の全アカウントを読みます。
  - `unread_only` を true にすると未読だけを返します。`limit` は既定 20 件、最大 50 件で、全アカウントを合わせた件数です。`folder` の既定は `INBOX` です。
  - アカウントごとの総数と未読数も返します。読めなかったアカウントはエラーを添えて、ほかのアカウントの結果は返します。
  - アカウントは並行して読み、1つあたり30秒で打ち切ります。
- `get_message`: `list_messages` の `id` で1通を読みます。差出人、宛先、日時、テキスト本文（HTML だけならテキストに変換）、添付ファイルの一覧を返します。
  - 本文は `max_chars`（既定 20000、最大 100000）文字で切ります。25 MB を超えるメールは読みません。
  - ID には UIDVALIDITY を含めているので、サーバー側でフォルダが作り直されていたら、別のメールを返さずにエラーにします。

ID に入っているアカウントが呼び出した利用者のものでなければ、「見つからない」として扱います。

## 暗号化の土台

`src/crypto.rs` はエンベロープ暗号化を実装しています。

- マスター鍵は `cargo run -- keygen --out master_key` で作ります。権限 0600 で書き出し、既存のファイルは上書きしません。Docker secret としてコンテナに渡し、データと同じ場所には置きません。
- ユーザーごとのデータ鍵をマスター鍵で包み、包んだ値だけを保存します。包むときの追加認証データ（AAD）にユーザー ID を入れるので、別ユーザーの行に移しても復号できません。
- 認証情報と本文キャッシュはデータ鍵と XChaCha20-Poly1305 で暗号化します。本文キャッシュの AAD はユーザー、アカウント、フォルダ、UIDVALIDITY、UID の組です。
- 鍵はメモリ上でゼロ化され、`Debug` 出力にも出ません。

## 開発

ソースの構成:

| ディレクトリ | 中身 |
| --- | --- |
| `src/auth/` | OAuth 認可サーバー、CIMD の取得と検証、トークンと PKCE |
| `src/mail/` | IMAP、SMTP、プロバイダーごとの設定、Outlook の OAuth、アカウントの保存、メールの読み取り |
| `src/mcp/` | MCP のツール |
| `src/server/` | アプリの状態、ルーター、起動、期限付きの一時データ |
| `src/store/` | SQLite（利用者とパスキー、メールアカウント、OAuth のトークン） |
| `src/web/` | ログイン、パスキー、アカウント画面 |
| `src/crypto.rs`、`src/config.rs` | 暗号化、設定 |
| `tests/` | 結合テスト（`tests/common/` は共通の準備） |

```bash
cargo test
```

パスキーの登録とログインは、Chromium の仮想認証器を使ったブラウザでの確認もしています（リポジトリには含めていません）。

ローカルで画面を見るときは TLS なしで起動できます（公開 URL が localhost のときだけ）。

```bash
PUBLIC_URL=http://localhost:8080 DATA_DIR=./data MASTER_KEY_FILE=./master_key LISTEN=127.0.0.1:8080 cargo run -- serve --no-tls
```

```bash
cargo clippy --all-targets -- -D warnings
```

CI では fmt、clippy、テストに加えて `cargo deny`（既知の脆弱性、ライセンス、取得元）を実行します。脆弱性の確認は `cargo audit` と同じ RustSec のデータベースを使います。
