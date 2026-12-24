//! Embeds the real installer. `scripts/release/setup_preview.ps1` builds that
//! first and names it here; without it, such as in tests, the setup window
//! still builds and says that it has nothing to install.
use std::{env, path::PathBuf};

#[path = "../../installer/build_icon.rs"]
#[allow(dead_code)]
mod icon;

const INNER: &str = "WCLEANER_INNER_SETUP";

fn main() {
    icon::compile(&resources());
    println!("cargo::rerun-if-env-changed={INNER}");
    let copy = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("inner-setup.exe");
    match env::var_os(INNER).filter(|path| !path.is_empty()) {
        Some(path) => {
            println!("cargo::rerun-if-changed={}", PathBuf::from(&path).display());
            std::fs::copy(&path, &copy).expect("could not read the installer to embed");
        }
        None => std::fs::write(&copy, []).unwrap(),
    }
    if env::var("TARGET").unwrap().ends_with("-msvc") {
        // Setup runs from a downloads folder. Never load a DLL from there.
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}

/// The icon, and what Explorer shows about the file.
fn resources() -> String {
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let numbers = version.replace('.', ",");
    let icon = env::current_dir()
        .unwrap()
        .join("../../installer/WCleaner.ico");
    let icon = icon.display().to_string().replace('\\', "/");
    let script = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("setup.rc");
    let text = format!(
        r#"101 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {numbers},0
PRODUCTVERSION {numbers},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Cog Works"
      VALUE "FileDescription", "WCleaner Setup"
      VALUE "FileVersion", "{version}.0"
      VALUE "ProductName", "WCleaner"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    std::fs::write(&script, text).unwrap();
    script.display().to_string()
}
