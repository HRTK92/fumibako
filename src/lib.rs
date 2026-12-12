//! fumibako: a mail MCP server for Gmail, iCloud and Outlook.com.
//!
//! - `auth`: OAuth authorization server (connections from Claude), CIMD, tokens
//! - `mail`: mail server connections, providers, encrypted account storage, reading mail
//! - `mcp`: MCP tools
//! - `server`: app state, router, startup
//! - `store`: SQLite storage
//! - `web`: user-facing pages and passkeys

pub mod auth;
pub mod config;
pub mod crypto;
pub mod mail;
pub mod mcp;
pub mod server;
pub mod store;
pub mod web;
