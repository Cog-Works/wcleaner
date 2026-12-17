//! Exercise the linked desktop binary as a local DisplayIcon source. Never
//! launch the EXE or touch the user's real installed-app inventory.
#![cfg(windows)]

#[test]
fn installed_program_can_use_the_executable_or_its_negative_resource_id() {
    let exe = env!("CARGO_BIN_EXE_wcleaner-desktop");
    let indexed = wcleaner_windows::program_icon(&format!(r#""{exe}",0"#)).expect("desktop icon");
    let by_id = wcleaner_windows::program_icon(&format!(r#""{exe}",-101"#)).expect("Sweep icon");
    assert_eq!(indexed, by_id);
    assert!(wcleaner_windows::program_icon(&format!(r#""{exe}",-32767"#)).is_none());
}
