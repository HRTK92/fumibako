# fumibako

Gmail、iCloud、Outlook.com をまとめて扱う Rust 製のメール MCP サーバーです。公開サーバーに置き、招待した複数のユーザーが Claude（Web・スマホ）から使うことを想定しています。

## 進み具合

開発プランの実装ステップに沿って進めます。

| ステップ | 内容 | 状態 |
| --- | --- | --- |
| 1 | メール接続の検証（3社の IMAP 取得と SMTP 送信） | `probe` コマンドを実装。実アカウントでの確認待ち |
| 2 | 認証（パスキー、OAuth 認可サーバー、ダミーツールで claude.ai から接続） | 未着手 |
| 3 | アカウント管理（招待、暗号化保存、Outlook 連携） | 暗号化の土台（`src/crypto.rs`）のみ |
| 4 | 検索と読み取り（同期、tantivy、日本語検索、本文キャッシュ） | 未着手 |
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

## 暗号化の土台

`src/crypto.rs` はエンベロープ暗号化を実装しています。

- マスター鍵は `cargo run -- keygen --out master_key` で作ります。権限 0600 で書き出し、既存のファイルは上書きしません。Docker secret としてコンテナに渡し、データと同じ場所には置きません。
- ユーザーごとのデータ鍵をマスター鍵で包み、包んだ値だけを保存します。包むときの追加認証データ（AAD）にユーザー ID を入れるので、別ユーザーの行に移しても復号できません。
- 認証情報と本文キャッシュはデータ鍵と XChaCha20-Poly1305 で暗号化します。本文キャッシュの AAD はユーザー、アカウント、フォルダ、UIDVALIDITY、UID の組です。
- 鍵はメモリ上でゼロ化され、`Debug` 出力にも出ません。

## 開発

```bash
cargo test
```

```bash
cargo clippy --all-targets -- -D warnings
```

CI では fmt、clippy、テストに加えて `cargo deny`（既知の脆弱性、ライセンス、取得元）を実行します。脆弱性の確認は `cargo audit` と同じ RustSec のデータベースを使います。
