//! ISO 8601 UTC timestamp formatting and parsing.

use std::time::{SystemTime, UNIX_EPOCH};

pub(in crate::beads) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(0))
}

pub(in crate::beads) fn now_iso_timestamp() -> String {
    format_unix_ms_iso(now_unix_ms())
}

/// Pure-Rust RFC-3339 UTC millisecond formatter (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "u64 / 1000 fits i64; day-of-era is in 0..146097 and year-of-era in 0..400"
)]
pub(in crate::beads) fn format_unix_ms_iso(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) as i64;
    let millis = unix_ms % 1000;
    let days = secs.div_euclid(86_400);
    let rem_secs = secs.rem_euclid(86_400);
    let hour = rem_secs / 3600;
    let minute = (rem_secs % 3600) / 60;
    let second = rem_secs % 60;

    // Howard Hinnant civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Parse an RFC-3339 / ISO-8601 timestamp into signed Unix epoch milliseconds.
///
/// Supports `YYYY-MM-DDTHH:MM:SS`, optional fractional seconds (`.s` .. `.nnnnnnnnn`), and `Z` or
/// `±HH:MM` timezone offsets. Returns `None` for malformed dates/times.
pub(in crate::beads) fn parse_iso_timestamp_ms(raw: &str) -> Option<i128> {
    let trimmed = raw.trim();
    let (date_part, time_and_tz) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once('t'))
        .or_else(|| trimmed.split_once(' '))?;

    let mut date_iter = date_part.split('-');
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: u32 = date_iter.next()?.parse().ok()?;
    let day: u32 = date_iter.next()?.parse().ok()?;
    if date_iter.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (time_part, tz_offset_secs) = split_timezone(time_and_tz)?;
    let (hms_part, frac_ms) = match time_part.split_once('.') {
        Some((hms, frac)) => (hms, parse_fractional_millis(frac)?),
        None => (time_part, 0_i128),
    };

    let mut hms_iter = hms_part.split(':');
    let hour: u32 = hms_iter.next()?.parse().ok()?;
    let minute: u32 = hms_iter.next()?.parse().ok()?;
    let second: u32 = hms_iter.next()?.parse().ok()?;
    if hms_iter.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let clamped_second = second.min(59);

    let days = days_from_civil(year, month, day)?;
    let total_secs = i128::from(days)
        .checked_mul(86_400)?
        .checked_add(i128::from(hour) * 3_600)?
        .checked_add(i128::from(minute) * 60)?
        .checked_add(i128::from(clamped_second))?
        .checked_sub(i128::from(tz_offset_secs))?;
    total_secs.checked_mul(1_000)?.checked_add(frac_ms)
}

fn split_timezone(time_and_tz: &str) -> Option<(&str, i64)> {
    if let Some(stripped) = time_and_tz
        .strip_suffix('Z')
        .or_else(|| time_and_tz.strip_suffix('z'))
    {
        return Some((stripped, 0));
    }
    if let Some(pos) = time_and_tz.rfind(['+', '-']) {
        let time_part = time_and_tz.get(..pos)?;
        let sign_ch = time_and_tz.get(pos..pos.saturating_add(1))?;
        let offset_raw = time_and_tz.get(pos.saturating_add(1)..)?;
        let (hh_str, mm_str) = offset_raw.split_once(':')?;
        let hours: i64 = hh_str.parse().ok()?;
        let mins: i64 = mm_str.parse().ok()?;
        if !(0..=23).contains(&hours) || !(0..=59).contains(&mins) {
            return None;
        }
        let magnitude = hours * 3_600 + mins * 60;
        let signed = if sign_ch == "-" {
            -magnitude
        } else {
            magnitude
        };
        return Some((time_part, signed));
    }
    None
}

fn parse_fractional_millis(frac: &str) -> Option<i128> {
    if frac.is_empty() || !frac.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let mut digits = [0_u32; 3];
    for (idx, ch) in frac.chars().take(3).enumerate() {
        if let Some(slot) = digits.get_mut(idx) {
            *slot = ch.to_digit(10)?;
        }
    }
    let [d0, d1, d2] = digits;
    Some(i128::from(d0) * 100 + i128::from(d1) * 10 + i128::from(d2))
}

/// Howard Hinnant `days_from_civil` inverse with calendar day-of-month validation.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if is_leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let adj_year = if month <= 2 { year - 1 } else { year };
    let era = if adj_year >= 0 {
        adj_year
    } else {
        adj_year - 399
    } / 400;
    let yoe = adj_year - era * 400;
    let m_shifted = if month > 2 {
        i64::from(month) - 3
    } else {
        i64::from(month) + 9
    };
    let doy = (153 * m_shifted + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_timestamp_roundtrips_and_orders_offsets_accurately() {
        let formatted = format_unix_ms_iso(1_700_000_000_123);
        assert_eq!(formatted, "2023-11-14T22:13:20.123Z");
        assert_eq!(parse_iso_timestamp_ms(&formatted), Some(1_700_000_000_123));
        assert_eq!(
            parse_iso_timestamp_ms("2023-11-15T00:13:20.123+02:00"),
            Some(1_700_000_000_123)
        );
        assert_eq!(parse_iso_timestamp_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert!(parse_iso_timestamp_ms("2023-02-29T00:00:00Z").is_none());
        assert!(parse_iso_timestamp_ms("not-a-timestamp").is_none());
    }
}
