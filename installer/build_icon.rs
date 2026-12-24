//! Compile the same checked-in Sweep mark into each Windows executable.
//! Use the SDK/MinGW toolchain already building the binaries, not a separate
//! installed asset or a post-link editor (which would invalidate signatures).
use std::{env, path::PathBuf, process::Command};

fn main() {
    compile("wcleaner.rc");
}

/// `script` is relative to the installer folder, or absolute.
pub fn compile(script: &str) {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let target = env::var("TARGET").unwrap();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo::rerun-if-changed=../../installer/wcleaner.rc");
    println!("cargo::rerun-if-changed=../../installer/WCleaner.ico");

    let (mut resource, object) = if target.ends_with("-msvc") {
        let mut rc =
            find_msvc_tools::find(&target, "rc.exe").unwrap_or_else(|| Command::new("rc.exe"));
        let object = out.join("wcleaner.res");
        rc.args(["/nologo", "/fo"]).arg(&object).arg(script);
        (rc, object)
    } else {
        let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
        let arch = if arch == "x86" { "i686" } else { &arch };
        let mut rc = Command::new(format!("{arch}-w64-mingw32-windres"));
        // Honour a specific compiler flavour (e.g. GCC's POSIX variant)
        // even when the unqualified MinGW GCC is not on PATH.
        let cc = format!("CC_{}", target.replace('-', "_"));
        println!("cargo::rerun-if-env-changed={cc}");
        if let Some(compiler) = env::var_os(cc) {
            rc.arg("--preprocessor")
                .arg(compiler)
                .args(["--preprocessor-arg=-E", "--preprocessor-arg=-xc"]);
        }
        let object = out.join("wcleaner.o");
        rc.args(["-i", script, "-O", "coff", "-o"]).arg(&object);
        (rc, object)
    };

    let status = resource
        .current_dir("../../installer")
        .status()
        .expect("could not start the Windows SDK or MinGW resource compiler");
    assert!(status.success(), "failed to compile the WCleaner icon");
    println!("cargo::rustc-link-arg={}", object.display());
}
