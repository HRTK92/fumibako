//! fumibako: Gmail・iCloud・Outlook.comをまとめるメールMCPサーバー。
//!
//! - `auth`: OAuth 認可サーバー（Claude からの接続）、CIMD、トークン
//! - `mail`: メールサーバーとの接続、プロバイダ、アカウントの暗号化保存
//! - `mcp`: MCP のツール
//! - `server`: アプリの状態、ルーター、起動
//! - `store`: SQLite の保存層
//! - `web`: 利用者向けの画面とパスキー

pub mod auth;
pub mod config;
pub mod crypto;
pub mod mail;
pub mod mcp;
pub mod server;
pub mod store;
pub mod web;
