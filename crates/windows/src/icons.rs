//! Windows icon surfaces. No program, command, shell association or thumbnail
//! handler is invoked. All registry-derived paths are treated as untrusted.
mod fallback;
mod location;
pub use fallback::{has_program_icon_fallback, program_icon_for_entry};

use super::{wide_null, wide_string};
use std::{
    fs::File,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::HWND,
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
        DeleteDC, DeleteObject, GdiFlush, SelectObject,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, GetDriveTypeW,
        QueryDosDeviceW,
    },
    System::{LibraryLoader::GetModuleHandleW, Threading::GetCurrentThreadId},
    UI::{
        Shell::ExtractIconExW,
        WindowsAndMessaging::{
            DI_NORMAL, DestroyIcon, DrawIconEx, EnumThreadWindows, GetSystemMetrics,
            GetWindowTextW, HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON, LoadImageW, SM_CXICON,
            SM_CXSMICON, SendMessageW, WM_SETICON,
        },
    },
};

// The first and only RT_GROUP_ICON in installer/wcleaner.rc.
pub(super) const SWEEP: *const u16 = 101usize as *const u16;
const DRIVE_FIXED: u32 = 3;
pub const PROGRAM_ICON_SIZE: u32 = 48;

struct OwnedIcon(HICON);
impl Drop for OwnedIcon {
    fn drop(&mut self) {
        // SAFETY: Each non-null handle was returned to us by ExtractIconExW or
        // LoadImageW without LR_SHARED, and is not owned by another thread.
        if !self.0.is_null() {
            unsafe { DestroyIcon(self.0) };
        }
    }
}

fn application_icon(metric: i32) -> OwnedIcon {
    // SAFETY: The process image lives until exit. SWEEP is an integer resource
    // identifier (MAKEINTRESOURCE), not a string pointer. No path is loaded.
    unsafe {
        let instance = GetModuleHandleW(null());
        if instance.is_null() {
            return OwnedIcon(null_mut());
        }
        let size = GetSystemMetrics(metric);
        OwnedIcon(LoadImageW(instance, SWEEP, IMAGE_ICON, size, size, 0))
    }
}

/// Apply both task-switcher and title icons once ZGX has a native window.
/// The pinned ZGX does not expose HWNDs. Only visit this UI thread's own
/// top-level WCleaner windows, not the foreground window or other processes.
pub fn apply_window_icons() {
    // WM_SETICON borrows both handles. Keep them until the UI thread exits,
    // including through a hidden window, a remount or a native dialog.
    thread_local! {
        static ICONS: [OwnedIcon; 2] = [application_icon(SM_CXSMICON), application_icon(SM_CXICON)];
    }
    unsafe extern "system" fn visit(hwnd: HWND, pair: isize) -> i32 {
        let mut title = [0u16; 48];
        // SAFETY: EnumThreadWindows passes a window belonging to this thread,
        // and the writable buffer is the stated length in UTF-16 code units.
        let len = unsafe { GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32) };
        let title = title.iter().take(len as usize).copied();
        if !title.clone().eq("WCleaner".encode_utf16())
            && !title.eq("WCleaner Picker".encode_utf16())
        {
            return 1;
        }
        // SAFETY: This callback runs synchronously; pair points at ICONS for
        // the enumeration and the icon handles remain alive as noted above.
        let icons = unsafe { &*(pair as *const [OwnedIcon; 2]) };
        for (which, icon) in [ICON_SMALL, ICON_BIG].into_iter().zip(icons) {
            if !icon.0.is_null() {
                // SAFETY: Same-thread window, live borrowed HICON. ZGX owns
                // any previously installed handles, never destroy those.
                unsafe { SendMessageW(hwnd, WM_SETICON, which as usize, icon.0 as isize) };
            }
        }
        1
    }
    ICONS.with(|pair| {
        // SAFETY: Pass a borrowed reference only during synchronous enumeration.
        unsafe {
            EnumThreadWindows(
                GetCurrentThreadId(),
                Some(visit),
                std::ptr::from_ref(pair) as isize,
            )
        };
    });
}

/// `path` starts with a drive letter, a colon and a backslash.
fn on_fixed_drive(path: &str) -> bool {
    // parse() has established a drive-letter path. Check the kernel mapping
    // before touching the filesystem, even for a perfectly ordinary "Z:\".
    let drive = wide_null(&path[..2]);
    let mut mapping = [0u16; 512];
    // SAFETY: drive is terminated and the writable array has this many units.
    let n = unsafe { QueryDosDeviceW(drive.as_ptr(), mapping.as_mut_ptr(), mapping.len() as u32) };
    if n == 0 || !wide_string(&mapping).is_some_and(|target| location::local_volume(&target)) {
        return false;
    }
    // SAFETY: NUL-terminated absolute drive root, validated above.
    unsafe { GetDriveTypeW(wide_null(&path[..3]).as_ptr()) == DRIVE_FIXED }
}

fn local_resource(path: &str) -> Option<Vec<File>> {
    if !on_fixed_drive(path) {
        return None;
    }

    // Walk from the drive outwards, opening the *link itself* at each level.
    // Keep every component pinned without write/delete sharing for the short
    // path-based extraction. A sharing conflict or inaccessible path is a miss.
    let mut parts = Path::new(path).ancestors().collect::<Vec<_>>();
    parts.reverse();
    let mut pins = Vec::new();
    for part in parts.into_iter().skip(1) {
        let file = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ)
            .open(part)
            .ok()?;
        let metadata = file.metadata().ok()?;
        if metadata.file_attributes()
            & (FILE_ATTRIBUTE_REPARSE_POINT
                | FILE_ATTRIBUTE_DEVICE
                | FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
            != 0
            || if part == Path::new(path) {
                !metadata.is_file()
            } else {
                !metadata.is_dir()
            }
        {
            return None;
        }
        pins.push(file);
    }
    Some(pins)
}

/// Read the registered icon at its signed index. Returns premultiplied RGBA8
/// pixels only; an inaccessible/missing icon never makes an app disappear.
pub fn program_icon(description: &str) -> Option<Vec<u8>> {
    let (path, index) = location::parse(description, |name| std::env::var(name).ok())?;
    let _pins = local_resource(&path)?;
    let mut icon = OwnedIcon(null_mut());
    // SAFETY: Valid terminated path to a pinned .exe/.dll/.ico. Exactly one
    // output slot for one icon. This is a resource extractor, not ShellExecute.
    let count =
        unsafe { ExtractIconExW(wide_null(&path).as_ptr(), index, &mut icon.0, null_mut(), 1) };
    if count != 1 || icon.0.is_null() {
        return None;
    }
    rasterize(&icon)
}

// Draw on black and white so both alpha icons and older AND/XOR masks work.
// DrawIconEx does not guarantee a usable alpha channel for masked icons.
fn rasterize(icon: &OwnedIcon) -> Option<Vec<u8>> {
    const SIZE: i32 = PROGRAM_ICON_SIZE as i32;
    const BYTES: usize = (SIZE * SIZE * 4) as usize;
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIZE,
            biHeight: -SIZE,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: This memory DC and DIB belong to the worker thread. At 32 bpp
    // each top-down scanline is DWORD-aligned with no padding. The GDI object
    // is deselected before deletion on all paths. Flush before reading bytes,
    // never hold borrowed bitmap pixels across a draw or after deletion.
    unsafe {
        let dc = CreateCompatibleDC(null_mut());
        if dc.is_null() {
            return None;
        }
        let mut bits = null_mut();
        let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bitmap.is_null() {
            DeleteDC(dc);
            return None;
        }
        let previous = SelectObject(dc, bitmap);
        let pixels = if previous.is_null() || bits.is_null() {
            None
        } else {
            let draw = |background| {
                std::ptr::write_bytes(bits.cast::<u8>(), background, BYTES);
                let drawn = DrawIconEx(dc, 0, 0, icon.0, SIZE, SIZE, 0, null_mut(), DI_NORMAL);
                let flushed = GdiFlush();
                (drawn != 0 && flushed != 0)
                    .then(|| std::slice::from_raw_parts(bits.cast::<u8>(), BYTES).to_vec())
            };
            draw(0).zip(draw(255))
        };
        if !previous.is_null() {
            SelectObject(dc, previous);
        }
        DeleteDC(dc);
        DeleteObject(bitmap);
        let (mut rgba, white) = pixels?;
        for (pixel, light) in rgba
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(white.as_chunks::<4>().0)
        {
            pixel[3] = 255 - light[0].saturating_sub(pixel[0]);
            pixel.swap(0, 2);
        }
        rgba.as_chunks::<4>()
            .0
            .iter()
            .any(|pixel| pixel[3] != 0)
            .then_some(rgba)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ico_read_is_non_mutating_and_releases_file_handles() {
        const ICO: &[u8] = include_bytes!("../../../installer/WCleaner.ico");
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("Sample, Program.ico");
        let description = format!(r#""{}",0"#, path.display());
        assert!(program_icon(&description).is_none());
        std::fs::write(&path, b"not an icon").unwrap();
        assert!(program_icon(&description).is_none());
        std::fs::write(&path, ICO).unwrap();
        let pixels = program_icon(&description).expect("read the local Sweep icon");
        assert_eq!(pixels.len(), PROGRAM_ICON_SIZE.pow(2) as usize * 4);
        let rgba = pixels.as_chunks::<4>().0;
        assert!(rgba.iter().any(|[r, g, b, a]| *a > 240 && r > g && g > b));
        assert!(rgba.iter().any(|p| p[3] == 0));
        assert_eq!(std::fs::read(&path).unwrap(), ICO);
        std::fs::remove_file(&path).unwrap();
        assert!(program_icon(&description).is_none());
    }
}
