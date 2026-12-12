//! Provider defaults (IMAP/SMTP hosts and ports, authentication method).

use std::fmt;
use std::str::FromStr;

/// SMTP encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// TLS from the start (port 465).
    ImplicitTls,
    /// Plain connection upgraded with STARTTLS (port 587). Never authenticates in plaintext.
    StartTls,
}

/// Authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    /// App password (Gmail, iCloud).
    AppPassword,
    /// OAuth2 access token sent with XOAUTH2 (Outlook.com).
    XOAuth2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Gmail,
    ICloud,
    Outlook,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub imap_host: &'static str,
    pub imap_port: u16,
    pub smtp_host: &'static str,
    pub smtp_port: u16,
    pub smtp_security: SmtpSecurity,
    pub auth: AuthMethod,
}

impl Provider {
    pub const ALL: [Provider; 3] = [Provider::Gmail, Provider::ICloud, Provider::Outlook];

    pub fn endpoints(self) -> Endpoints {
        match self {
            Provider::Gmail => Endpoints {
                imap_host: "imap.gmail.com",
                imap_port: 993,
                smtp_host: "smtp.gmail.com",
                smtp_port: 465,
                smtp_security: SmtpSecurity::ImplicitTls,
                auth: AuthMethod::AppPassword,
            },
            Provider::ICloud => Endpoints {
                imap_host: "imap.mail.me.com",
                imap_port: 993,
                smtp_host: "smtp.mail.me.com",
                smtp_port: 587,
                smtp_security: SmtpSecurity::StartTls,
                auth: AuthMethod::AppPassword,
            },
            Provider::Outlook => Endpoints {
                imap_host: "outlook.office365.com",
                imap_port: 993,
                smtp_host: "smtp-mail.outlook.com",
                smtp_port: 587,
                smtp_security: SmtpSecurity::StartTls,
                auth: AuthMethod::XOAuth2,
            },
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Gmail => "gmail",
            Provider::ICloud => "icloud",
            Provider::Outlook => "outlook",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "gmail" => Ok(Provider::Gmail),
            "icloud" => Ok(Provider::ICloud),
            "outlook" | "outlook.com" | "hotmail" => Ok(Provider::Outlook),
            other => Err(format!("unknown provider: {other} (gmail|icloud|outlook)")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trip() {
        for p in Provider::ALL {
            assert_eq!(p.as_str().parse::<Provider>().unwrap(), p);
        }
        assert!("yahoo".parse::<Provider>().is_err());
    }

    #[test]
    fn outlook_uses_oauth() {
        assert_eq!(Provider::Outlook.endpoints().auth, AuthMethod::XOAuth2);
        assert_eq!(Provider::Gmail.endpoints().auth, AuthMethod::AppPassword);
    }
}
