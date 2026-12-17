//! Exercise the Windows icon selector with the linked PE and synthetic
//! installation metadata. Never launch an EXE or create registry records.
#![cfg(windows)]

#[test]
fn installed_program_can_use_the_executable_or_its_negative_resource_id() {
    let exe = env!("CARGO_BIN_EXE_wcleaner-desktop");
    let indexed = wcleaner_windows::program_icon(&format!(r#""{exe}",0"#)).expect("desktop icon");
    let by_id = wcleaner_windows::program_icon(&format!(r#""{exe}",-101"#)).expect("Sweep icon");
    assert_eq!(indexed, by_id);
    assert!(wcleaner_windows::program_icon(&format!(r#""{exe}",-32767"#)).is_none());
}

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};
use wcleaner_windows::{PROGRAM_ICON_SIZE, program_icon, program_icon_for_entry};

const DESKTOP: &str = env!("CARGO_BIN_EXE_wcleaner-desktop");
const FIXTURE_PRODUCT: &str = "{966AC2F7-AB81-4F31-A75D-692B193E5F89}";

struct FixtureDir(PathBuf);

impl FixtureDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let suffix = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "wcleaner-program-icons-{}-{suffix}",
                std::process::id()
            ));
            match fs::create_dir(&root) {
                Ok(()) => return Self(root),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create local fixture directory: {error}"),
            }
        }
    }

    fn folder(&self, name: &str) -> PathBuf {
        let folder = self.0.join(name);
        fs::create_dir(&folder).unwrap();
        folder
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn display_icon(path: &Path, index: i32) -> String {
    format!(r#""{}",{index}"#, path.to_str().unwrap())
}

fn executable_fixture(folder: &Path, file: &str) {
    let executable = folder.join(file);
    // A known local PE resource fixture, never executed. A hard link avoids
    // copying the debug EXE when Cargo and TEMP are on the same local drive.
    if fs::hard_link(DESKTOP, &executable).is_err() {
        fs::copy(DESKTOP, executable).unwrap();
    }
}

fn registered_exe_pixels() -> Vec<u8> {
    program_icon(&display_icon(Path::new(DESKTOP), -101)).expect("linked fixture icon")
}

fn assert_image(pixels: &[u8]) {
    assert_eq!(
        pixels.len(),
        (PROGRAM_ICON_SIZE * PROGRAM_ICON_SIZE * 4) as usize
    );
    assert!(pixels.chunks_exact(4).any(|pixel| pixel[3] != 0));
}

// Single 16×16 32-bit ICO plus AND mask. The solid blue fixture must differ
// from the native Sweep mark, so precedence cannot accidentally pass by
// extracting the right icon bytes from the wrong source.
fn write_registered_ico(path: &Path) {
    const SIZE: usize = 16;
    const PIXELS: usize = SIZE * SIZE * 4;
    const MASK: usize = SIZE * 4;
    let mut ico = vec![0, 0, 1, 0, 1, 0, SIZE as u8, SIZE as u8, 0, 0];
    ico.extend([1, 0, 32, 0]); // planes and bits per pixel
    ico.extend(((40 + PIXELS + MASK) as u32).to_le_bytes());
    ico.extend(22_u32.to_le_bytes()); // single embedded DIB offset
    ico.extend(40_u32.to_le_bytes());
    ico.extend((SIZE as u32).to_le_bytes());
    ico.extend(((2 * SIZE) as u32).to_le_bytes()); // XOR + AND rows
    ico.extend([1, 0, 32, 0]);
    ico.extend([0; 24]); // BI_RGB; unused metrics/palette fields
    for _ in 0..(SIZE * SIZE) {
        ico.extend([240, 35, 10, 255]); // BGRA
    }
    ico.extend([0; MASK]);
    fs::write(path, ico).unwrap();
}

fn entry(name: &str, publisher: &str, folder: &Path, kind: InstallKind) -> InstallEntry {
    let product_id = (kind == InstallKind::Msi).then(|| FIXTURE_PRODUCT.to_owned());
    let uninstall_subkey = product_id.as_deref().unwrap_or(name);
    InstallEntry {
        stable_id: format!("program-icon-fixture:{name}"),
        display_name: name.into(),
        publisher: Some(publisher.into()),
        install_location: Some(folder.to_str().unwrap().to_owned()),
        version: Some("3.99.42".into()),
        uninstall_command: None,
        quiet_uninstall_command: None,
        registry_key: Some(format!(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{uninstall_subkey}"
        )),
        product_id,
        owner_sid: None,
        registry_view: Some(RegistryView::X64),
        account_scope: AccountScope::Machine,
        kind,
        size_bytes: None,
        system_component: false,
        hidden: false,
    }
}

#[test]
fn registered_display_icon_precedes_a_known_redlauncher_fallback() {
    let fixture = FixtureDir::new();
    let folder = fixture.folder("REDlauncher");
    executable_fixture(&folder, "REDlauncher.exe");
    let registered = folder.join("registered.ico");
    write_registered_ico(&registered);
    let entry = entry("REDlauncher", "CD Projekt RED", &folder, InstallKind::Exe);
    let direct = display_icon(&registered, 0);
    let expected = program_icon(&direct).expect("decode the registered local ICO");
    let fallback = registered_exe_pixels();
    assert_image(&expected);
    assert_ne!(expected, fallback);
    assert_eq!(
        program_icon_for_entry(&entry, Some(&direct)),
        Some(expected),
        "an explicit valid registration wins"
    );
    assert_eq!(
        program_icon_for_entry(&entry, None),
        Some(fallback.clone()),
        "known launcher lookup reads the exact local executable resource"
    );
    assert_eq!(
        program_icon_for_entry(&entry, Some(&display_icon(&folder.join("missing.ico"), 0))),
        Some(fallback),
        "a stale explicit resource does not suppress a verified fallback"
    );
}

#[test]
fn riot_client_and_python_launcher_use_only_their_known_executable_resource() {
    for (name, publisher, folder_name, filename, kind) in [
        (
            "Riot Client",
            "Riot Games, Inc.",
            "Riot Client",
            "RiotClientServices.exe",
            InstallKind::Exe,
        ),
        (
            "Python Launcher",
            "Python Software Foundation",
            "Launcher",
            "py.exe",
            InstallKind::Msi,
        ),
    ] {
        let fixture = FixtureDir::new();
        let folder = fixture.folder(folder_name);
        executable_fixture(&folder, "unrelated.exe");
        let entry = entry(name, publisher, &folder, kind);
        let miss = program_icon_for_entry(&entry, None);
        assert!(miss.is_none(), "do not guess another executable for {name}");
        executable_fixture(&folder, filename);
        assert_eq!(
            program_icon_for_entry(&entry, None),
            Some(registered_exe_pixels()),
            "valid known resource for {name}"
        );
    }
}

#[test]
fn uncertain_identity_or_missing_registry_evidence_has_no_fallback() {
    let fixture = FixtureDir::new();
    let folder = fixture.folder("REDlauncher");
    executable_fixture(&folder, "REDlauncher.exe");
    let valid = entry("REDlauncher", "CD Projekt RED", &folder, InstallKind::Exe);
    assert!(
        program_icon_for_entry(
            &InstallEntry {
                publisher: Some("Other Publisher".into()),
                ..valid.clone()
            },
            None,
        )
        .is_none()
    );
    let unknown = InstallEntry {
        display_name: "Other Program".into(),
        ..valid.clone()
    };
    assert!(!wcleaner_windows::has_program_icon_fallback(&unknown));
    assert!(program_icon_for_entry(&unknown, None).is_none());
    assert!(
        program_icon_for_entry(
            &unknown,
            Some(r"\\remote.invalid\Programs\registered.ico,0"),
        )
        .is_none(),
        "no remote resource is opened; the UI keeps initials"
    );
    assert!(
        program_icon_for_entry(
            &InstallEntry {
                owner_sid: Some("S-1-5-21-101-102-103-104".into()),
                ..valid.clone()
            },
            None,
        )
        .is_none(),
        "a machine installation cannot simultaneously claim a user SID"
    );

    let wrong_folder = fixture.folder("Other Install");
    executable_fixture(&wrong_folder, "REDlauncher.exe");
    assert!(
        program_icon_for_entry(
            &InstallEntry {
                install_location: Some(wrong_folder.to_str().unwrap().to_owned()),
                ..valid
            },
            None,
        )
        .is_none()
    );

    let python_root = fixture.folder("Python399");
    executable_fixture(&python_root, "python.exe");
    let component = entry(
        "Python 3.99.42 Core Interpreter (64-bit)",
        "Python Software Foundation",
        &python_root,
        InstallKind::Msi,
    );
    assert!(
        program_icon_for_entry(&component, None).is_none(),
        "a plausible filename without matching PEP 514 registration is not evidence"
    );
}
