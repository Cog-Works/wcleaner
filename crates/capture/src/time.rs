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

#[cfg(test)]
mod tests {
    use super::normalized_capture_system_time;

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
