//! DisplayIcon is untrusted data, not a command or a shell parsing name.
//! This gate does no I/O. Check the drive and each component separately.

pub(super) fn parse(
    value: &str,
    expand: impl FnOnce(&str) -> Option<String>,
) -> Option<(String, i32)> {
    if value.len() > 960 || value.chars().any(char::is_control) {
        return None;
    }
    let value = value.trim();
    // A comma can be part of the filename. Only a final integer is an index.
    let (raw, index) = value
        .rsplit_once(',')
        .and_then(|(path, tail)| Some((path.trim_end(), tail.trim().parse::<i32>().ok()?)))
        .unwrap_or((value, 0));
    if index.unsigned_abs() > u16::MAX as u32 {
        return None;
    }
    let raw = match raw.strip_prefix('"') {
        Some(quoted) => quoted.strip_suffix('"')?,
        None => raw,
    };
    let path = if let Some(suffix) = raw.strip_prefix('%') {
        let (name, rest) = suffix.split_once('%')?;
        if !matches!(
            name.to_ascii_uppercase().as_str(),
            "SYSTEMROOT"
                | "WINDIR"
                | "PROGRAMFILES"
                | "PROGRAMFILES(X86)"
                | "PROGRAMW6432"
                | "LOCALAPPDATA"
                | "APPDATA"
                | "PROGRAMDATA"
                | "USERPROFILE"
        ) || !rest.starts_with('\\')
        {
            return None;
        }
        format!("{}{rest}", expand(name)?.trim_end_matches('\\'))
    } else {
        raw.to_owned()
    };
    // Some installers write C:/App/App.exe. Windows reads both the same way.
    let path = path.replace('/', r"\");
    // Stay within MAX_PATH. Never normalize aliases or accept UNC, devices,
    // alternate data streams, wildcards, traversal or a command suffix.
    if !matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
        || path.encode_utf16().count() >= 260
        || path[3..].contains(['/', ':', '"', '%', '?', '*', '|', '<', '>'])
        || path.chars().any(char::is_control)
    {
        return None;
    }
    for part in path[3..].split('\\') {
        let stem = part.split('.').next()?.trim_end().to_ascii_uppercase();
        let port = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"));
        if part.is_empty()
            || part.ends_with([' ', '.'])
            || matches!(
                stem.as_str(),
                "CON" | "AUX" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
            )
            || port.is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n))
        {
            return None;
        }
    }
    let name = path.rsplit('\\').next()?;
    let known = name.rsplit_once('.').is_some_and(|(_, extension)| {
        matches!(
            extension.to_ascii_lowercase().as_str(),
            "exe" | "dll" | "ico"
        )
    });
    if !known && (name.contains('.') || !in_installer_cache(&path)) {
        return None;
    }
    Some((path, index))
}

/// Windows Installer keeps a product's icon in `Installer\{product code}` and
/// uses the name from the package, which often has no extension.
fn in_installer_cache(path: &str) -> bool {
    let mut parts = path.rsplit('\\').skip(1);
    parts.next().is_some_and(|code| {
        code.len() == 38
            && code.starts_with('{')
            && code.ends_with('}')
            && code[1..37]
                .bytes()
                .all(|b| b == b'-' || b.is_ascii_hexdigit())
    }) && parts
        .next()
        .is_some_and(|folder| folder.eq_ignore_ascii_case("Installer"))
}

/// Reject mapped drives, SUBST and other DOS-device redirects before opening
/// the first file or directory.
pub(super) fn local_volume(target: &str) -> bool {
    target
        .strip_prefix(r"\Device\HarddiskVolume")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spaces_commas_quotes_indices_and_known_roots() {
        for (raw, path, index) in [
            (
                r#""C:\Program Files\Editor, Inc\editor.exe", 0"#,
                r"C:\Program Files\Editor, Inc\editor.exe",
                0,
            ),
            (
                r"C:\Apps\Studio, Alpha\studio.DLL,-213",
                r"C:\Apps\Studio, Alpha\studio.DLL",
                -213,
            ),
            (
                r"C:\Windows\Installer\{123}\logo.ico",
                r"C:\Windows\Installer\{123}\logo.ico",
                0,
            ),
            (
                r#""%SystemRoot%\System32\shell32.dll",42"#,
                r"C:\Windows\System32\shell32.dll",
                42,
            ),
            (r"D:\工具\绘图.exe,-1", r"D:\工具\绘图.exe", -1),
            (
                "C:/Games/Client/Client.exe",
                r"C:\Games\Client\Client.exe",
                0,
            ),
            (
                r"C:\Windows\Installer\{90632ABF-5B58-497B-AC5D-C2B3A825672B}\main_icon",
                r"C:\Windows\Installer\{90632ABF-5B58-497B-AC5D-C2B3A825672B}\main_icon",
                0,
            ),
        ] {
            assert_eq!(
                parse(raw, |_| Some(r"C:\Windows".into())),
                Some((path.into(), index))
            );
        }
    }

    #[test]
    fn ambiguous_or_untrusted_values_fail_before_io() {
        for raw in [
            "",
            "relative.exe",
            r"C:relative.exe",
            r"\\server\share\i.ico",
            r"\\?\C:\App.exe",
            r"\\.\C:\App.exe",
            r"\\?\UNC\server\share\i.ico",
            r"file:///C:/App.exe",
            "https://example.org/favicon.ico",
            "//server/share/i.ico",
            "C://Apps/App.exe",
            "C:/Apps/../App.exe",
            r"C:\Apps\main_icon",
            r"C:\Windows\Installer\main_icon",
            r"C:\Apps\{90632ABF-5B58-497B-AC5D-C2B3A825672B}\main_icon",
            r"C:\Windows\Installer\{90632ABF-5B58-497B-AC5D-C2B3A825672B}\setup.cmd",
            r"C:\..\A.ico",
            r"C:\.\A.ico",
            r"C:\dir.\a.ico",
            r"C:\dir \a.ico",
            r"C:\A.exe:stream.ico",
            r"C:\A*.exe",
            r"C:\A.lnk",
            r"C:\A.url",
            r"C:\A.exe,0,1",
            r"C:\A.exe,abc",
            r"C:\A.exe,",
            r"C:\A.exe,-2147483648",
            r"C:\A.exe,65536",
            r#""C:\A.exe" --arg"#,
            r#""C:\A.exe"#,
            r#"C:\A.exe""#,
            r"C:\A.exe /silent",
            "C:\\a\0b.exe",
            r"C:\CON.ico",
            r"C:\LPT1\x.exe",
            r"C:\nul .ico",
            r"C:\COM².exe",
            r"%TEMP%\foo.ico",
            r"%PROGRAMFILES%\%Other%\foo.ico",
            r"%ProgramFiles%evil\app.exe",
            r"C:\folder\\app.exe",
            r"@C:\App.dll,-12",
        ] {
            assert!(parse(raw, |_| Some(r"C:\Base".into())).is_none(), "{raw}");
        }
        assert!(
            parse(r"%ProgramFiles%\foo.exe", |_| Some(
                r"\\server\share".into()
            ))
            .is_none()
        );
        assert!(parse(r"%ProgramFiles%\foo.exe", |_| None).is_none());
        assert!(parse(&format!(r"C:\{}.ico", "x".repeat(260)), |_| None).is_none());
    }

    #[test]
    fn only_plain_local_volume_mappings_are_eligible() {
        assert!(local_volume(r"\Device\HarddiskVolume10"));
        for target in [
            r"\Device\Mup\server\share",
            r"\Device\LanmanRedirector\foo",
            r"\??\C:\Alias",
            r"\Device\HarddiskVolume1\junction",
            r"\Device\HarddiskVolume",
            r"\Device\CdRom0",
        ] {
            assert!(!local_volume(target));
        }
    }
}
