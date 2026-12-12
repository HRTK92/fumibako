//! fumibako: a mail MCP server for Gmail, iCloud and Outlook.com.
//!
//! - `actions`: write actions (drafts, send, trash, delete) and their approval rules
//! - `auth`: OAuth authorization server (connections from Claude), CIMD, tokens
//! - `mail`: mail server connections, providers, encrypted account storage, reading mail
//! - `mcp`: MCP tools
//! - `search`: per-user search index (tantivy + lindera)
//! - `server`: app state, router, startup
//! - `store`: SQLite storage
//! - `sync`: keeps the search index in step with the mailboxes
//! - `web`: user-facing pages and passkeys

pub mod actions;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod mail;
pub mod mcp;
pub mod search;
pub mod server;
pub mod store;
pub mod sync;
pub mod time;
pub mod web;
