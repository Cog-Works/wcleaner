//! What Windows calls the person who is signed in. Read-only and only for
//! display: it is never stored, logged or sent, and nothing is decided by it.
use super::{wide_null, wide_string};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    NetworkManagement::NetManagement::{NetApiBufferFree, NetUserGetInfo, USER_INFO_10},
    Security::Authentication::Identity::{
        EXTENDED_NAME_FORMAT, GetUserNameExW, NameDisplay, NameSamCompatible,
    },
    System::WindowsProgramming::GetComputerNameW,
};

/// A name to greet somebody with: the first name on the account, or else the
/// account's own name. A work account may ask its domain controller, so call
/// this away from the UI thread.
pub fn signed_in_first_name() -> Option<String> {
    let account = account_name(NameSamCompatible)?;
    let (domain, user) = account.split_once('\\').unwrap_or(("", &account));
    // Only this PC's own accounts are looked up here. A work account with the
    // same user name as a local one is somebody else.
    let full = if computer_name().is_some_and(|pc| pc.eq_ignore_ascii_case(domain)) {
        local_full_name(user)
    } else {
        account_name(NameDisplay)
    };
    full.as_deref()
        .and_then(first_name)
        .or_else(|| first_name(user))
}

/// "Ada Lovelace" and "Lovelace, Ada" are both Ada. An initial alone is no
/// name to greet anybody with.
fn first_name(full: &str) -> Option<String> {
    const LONGEST: usize = 32;
    let clean: String = full
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let given = match clean.split_once(',') {
        Some((_, given)) if !given.trim().is_empty() => given,
        Some((family, _)) => family,
        None => &clean,
    };
    let word = given
        .split_whitespace()
        .find(|word| !word.ends_with('.') && word.chars().count() > 1)
        .or_else(|| given.split_whitespace().next())?;
    (word.chars().count() <= LONGEST).then(|| word.to_owned())
}

fn account_name(format: EXTENDED_NAME_FORMAT) -> Option<String> {
    let mut buffer = [0u16; 512];
    let mut length = buffer.len() as u32;
    // SAFETY: `buffer` is writable for `length` UTF-16 units and both outlive
    // this synchronous call, which keeps neither pointer.
    let read = unsafe { GetUserNameExW(format, buffer.as_mut_ptr(), &mut length) };
    read.then(|| wide_string(&buffer)).flatten()
}

fn computer_name() -> Option<String> {
    let mut buffer = [0u16; 64];
    let mut length = buffer.len() as u32;
    // SAFETY: as in `account_name`.
    let read = unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut length) };
    (read != 0).then(|| wide_string(&buffer)).flatten()
}

fn local_full_name(user: &str) -> Option<String> {
    const LONGEST: usize = 256;
    let user = wide_null(user);
    let mut info: *mut u8 = null_mut();
    // SAFETY: `user` is null-terminated and outlives the call. No server means
    // this PC. On success `info` is an allocation this function has to free.
    let status = unsafe { NetUserGetInfo(null(), user.as_ptr(), 10, &mut info) };
    if status != 0 || info.is_null() {
        return None;
    }
    // SAFETY: level 10 returns one aligned USER_INFO_10. Its strings are
    // null-terminated and live in the same allocation, which is freed only
    // after the name was copied. The scan stops at the terminator.
    unsafe {
        let name = (*info.cast::<USER_INFO_10>()).usri10_full_name;
        let copied = (!name.is_null()).then(|| {
            (0..LONGEST)
                .map(|at| *name.add(at))
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>()
        });
        NetApiBufferFree(info.cast());
        copied.and_then(|name| wide_string(&name))
    }
}

#[cfg(test)]
mod tests {
    use super::first_name;

    #[test]
    fn a_greeting_uses_the_first_name_however_it_is_written() {
        for (full, first) in [
            ("Ada Lovelace", "Ada"),
            ("  Ada\tLovelace ", "Ada"),
            ("Lovelace, Ada M.", "Ada"),
            ("Lovelace,", "Lovelace"),
            ("A. Lovelace", "Lovelace"),
            ("ada", "ada"),
            ("X", "X"),
            ("李 小龙", "小龙"),
        ] {
            assert_eq!(first_name(full).as_deref(), Some(first), "{full}");
        }
        for empty in ["", "  ", "\u{7}", ","] {
            assert_eq!(first_name(empty), None);
        }
        assert_eq!(first_name(&"x".repeat(33)), None);
    }

    #[test]
    fn looking_up_the_name_never_fails_loudly() {
        if let Some(name) = super::signed_in_first_name() {
            assert!(!name.trim().is_empty());
        }
    }
}
