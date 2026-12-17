//! Gate only the standalone MSI update path. This is not a general privilege check.

pub const STANDALONE_UPDATE_BLOCKED: &str = if cfg!(all(
    feature = "inno-channel",
    not(feature = "store-channel")
)) {
    "The Inno Setup edition does not use the legacy MSI updater. To update manually, download the signed WCleaner Setup from https://github.com/suryavamsi6/wcleaner/releases when one is available. Do not use an MSI or unsigned preview."
} else {
    "Standalone MSI updates are unavailable for packaged builds or when Windows package identity cannot be verified. Update the Store edition through Microsoft Store."
};

const APPMODEL_ERROR_NO_PACKAGE: i32 = 15700;

fn allowed(store_channel: bool, package_result: Option<i32>) -> bool {
    !store_channel && package_result == Some(APPMODEL_ERROR_NO_PACKAGE)
}

pub fn standalone_updates_allowed() -> bool {
    if cfg!(any(feature = "store-channel", feature = "inno-channel")) {
        // Edition-specific binaries remain gated even if copied to another location.
        return false;
    }
    allowed(false, windows_package_result())
}

#[cfg(windows)]
fn windows_package_result() -> Option<i32> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    type Query = unsafe extern "system" fn(*mut u32, *mut u16) -> i32;
    // SAFETY: Resolve the documented export from the already loaded kernel32
    // to avoid a mandatory import on older systems. A null buffer requests the
    // required length; no package name or untrusted path is read.
    unsafe {
        let kernel = GetModuleHandleW(windows_sys::w!("kernel32.dll"));
        if kernel.is_null() {
            return None;
        }
        let address = GetProcAddress(kernel, windows_sys::s!("GetCurrentPackageFullName"))?;
        let query: Query = core::mem::transmute(address);
        let mut length = 0;
        Some(query(&mut length, std::ptr::null_mut()))
    }
}

#[cfg(not(windows))]
fn windows_package_result() -> Option<i32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_windows_confirmed_unpacked_standalone_may_update() {
        assert!(allowed(false, Some(APPMODEL_ERROR_NO_PACKAGE)));
        for result in [None, Some(0), Some(5), Some(87), Some(122), Some(-1)] {
            assert!(!allowed(false, result), "{result:?}");
        }
    }

    #[cfg(feature = "inno-channel")]
    #[test]
    fn inno_build_never_offers_msi_updates() {
        assert!(!standalone_updates_allowed());
        if !cfg!(feature = "store-channel") {
            assert!(STANDALONE_UPDATE_BLOCKED.contains("Inno Setup edition"));
        }
    }

    #[test]
    fn store_build_denies_even_after_extraction() {
        for result in [None, Some(122), Some(APPMODEL_ERROR_NO_PACKAGE)] {
            assert!(!allowed(true, result));
        }
    }
}
