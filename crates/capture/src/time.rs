pub fn normalized_capture_system_time(value: &str) -> Option<String> {
    if value.len() < 19 || value.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    let date_time = &value[..19];
    let rest = &value[19..];
    let fraction = if let Some(fraction) = rest.strip_suffix("+00:00") {
        if fraction.is_empty() {
            ""
        } else {
            fraction.strip_prefix('.')?
        }
    } else {
        let fraction = rest.strip_suffix('Z')?;
        if fraction.is_empty() {
            ""
        } else {
            fraction.strip_prefix('.')?
        }
    };
    if fraction.len() > 9 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut normalized_fraction = fraction.to_string();
    while normalized_fraction.len() < 9 {
        normalized_fraction.push('0');
    }
    Some(format!("{date_time}.{normalized_fraction}+00:00"))
}

pub fn capture_system_time_epoch_nanoseconds(value: &str) -> Option<u64> {
    let normalized = normalized_capture_system_time(value)?;
    if normalized.len() != "0000-00-00T00:00:00.000000000+00:00".len() {
        return None;
    }
    let number = |range: std::ops::Range<usize>| normalized.get(range)?.parse::<u32>().ok();
    let year = number(0..4)? as i32;
    let month = number(5..7)?;
    let day = number(8..10)?;
    let hour = number(11..13)?;
    let minute = number(14..16)?;
    let second = number(17..19)?;
    let nanosecond = number(20..29)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days_in_month {
        return None;
    }

    let adjusted_year = year - i32::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = month as i32 + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day as i32 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days_since_epoch = era * 146_097 + day_of_era - 719_468;
    let seconds_since_epoch = i64::from(days_since_epoch) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    let seconds = u64::try_from(seconds_since_epoch).ok()?;
    seconds
        .checked_mul(1_000_000_000)?
        .checked_add(u64::from(nanosecond))
}

#[cfg(test)]
mod tests {
    use super::{capture_system_time_epoch_nanoseconds, normalized_capture_system_time};

    #[test]
    fn capture_epoch_nanoseconds_parse_exact_utc_times() {
        assert_eq!(
            capture_system_time_epoch_nanoseconds("1970-01-01T00:00:00Z"),
            Some(0)
        );
        assert_eq!(
            capture_system_time_epoch_nanoseconds("1970-01-02T00:00:00Z"),
            Some(86_400_000_000_000)
        );
        assert_eq!(
            capture_system_time_epoch_nanoseconds("2026-12-14T01:59:34.1369217+00:00"),
            Some(1_797_213_574_136_921_700)
        );
        assert_eq!(
            capture_system_time_epoch_nanoseconds("2025-02-29T00:00:00Z"),
            None
        );
    }

    #[test]
    fn normalizes_fractional_utc_precision() {
        assert_eq!(
            normalized_capture_system_time("2026-12-13T20:30:23.4942728+00:00").as_deref(),
            Some("2026-12-13T20:30:23.494272800+00:00")
        );
        assert_eq!(
            normalized_capture_system_time("2026-12-13T20:30:23.5Z").as_deref(),
            Some("2026-12-13T20:30:23.500000000+00:00")
        );
    }
}
