//! Calendar helpers in UTC, without a date library.

/// Year, month (1-12) and day of a UNIX time. Howard Hinnant's civil_from_days.
pub fn civil(ts: i64) -> (i64, u32, u32) {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as u32, d as u32)
}

/// UNIX time of midnight UTC on a date. Howard Hinnant's days_from_civil.
pub fn from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400
}

/// Parses `YYYY-MM-DD` into the UNIX time of its midnight UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let ts = from_civil(y, m, d);
    // Reject dates such as 2026-02-31 that roll over into the next month.
    (civil(ts) == (y, m, d)).then_some(ts)
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(ts: i64) -> String {
    let (y, m, d) = civil(ts);
    let s = ts.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        (s % 3600) / 60,
        s % 60
    )
}

/// `YYYY-MM-DD HH:MM UTC`, for pages.
pub fn display(ts: i64) -> String {
    let (y, m, d) = civil(ts);
    let s = ts.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        s / 3600,
        (s % 3600) / 60
    )
}

/// IMAP date (`12-Dec-2026`) for SEARCH SINCE.
pub fn imap_date(ts: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d) = civil(ts);
    format!("{d}-{}-{y}", MONTHS[(m - 1) as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for ts in [0, 951_782_400, 1_797_033_600, 4_102_444_800] {
            let (y, m, d) = civil(ts);
            assert_eq!(from_civil(y, m, d), ts);
        }
    }

    #[test]
    fn formats() {
        assert_eq!(rfc3339(1_797_033_600 + 3661), "2026-12-12T01:01:01Z");
        assert_eq!(display(1_797_033_600), "2026-12-12 00:00 UTC");
        assert_eq!(imap_date(0), "1-Jan-1970");
        assert_eq!(imap_date(951_782_400), "29-Feb-2000");
    }

    #[test]
    fn parses_dates() {
        assert_eq!(parse_date("2026-12-12"), Some(1_797_033_600));
        assert_eq!(parse_date("2026-02-31"), None);
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("yesterday"), None);
    }
}
