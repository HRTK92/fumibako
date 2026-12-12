//! fumibako: Gmail・iCloud・Outlook.comをまとめるメールMCPサーバー。
//!
//! 現在はステップ1（メール接続の検証）と、暗号化の土台だけを実装している。

pub mod crypto;
pub mod mail;
pub mod provider;
