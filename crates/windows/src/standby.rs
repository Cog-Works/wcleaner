//! One Windows prompt while WCleaner is open.
//!
//! After the first prompt a standby helper keeps its admin rights until the
//! WCleaner window that started it is closed. It can do one thing: start the
//! bundled helper for one operation. That helper checks the plan, the approval
//! and the targets itself, exactly as when Windows asks every time.
//!
//! The two sides talk over a named pipe with a random name that accepts one
//! local connection. WCleaner checks that the process it started is at the
//! other end. The standby helper checks that the pipe belongs to a program in
//! its own folder. Nobody else can join later, and the helper ends when the
//! pipe closes, also when WCleaner crashes.
use crate::{ElevatedLaunchError, ElevatedWorkerLaunch, registry_wide};
use std::{
    io::{BufRead, BufReader, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, SetNamedPipeHandleState,
        },
        Threading::{
            GetProcessId, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
};

const PIPE_PREFIX: &str = r"\\.\pipe\wcleaner-standby-";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

static ENABLED: AtomicBool = AtomicBool::new(false);
static STANDBY: Mutex<Option<Standby>> = Mutex::new(None);

/// The desktop window calls this once. A command-line run stays one operation,
/// one helper.
pub fn ask_for_admin_once() {
    if !crate::store_channel() {
        ENABLED.store(true, Ordering::Release);
    }
}

pub(crate) fn asks_once() -> bool {
    !crate::store_channel() && ENABLED.load(Ordering::Acquire)
}

struct Standby {
    pipe: BufReader<std::fs::File>,
    process: ElevatedWorkerLaunch,
}

/// Starts the helper for one operation, with the admin rights that were given
/// before, or after asking for them now.
pub fn launch_worker_from_standby(
    secret_path: &Path,
    ask_windows: bool,
) -> Result<ElevatedWorkerLaunch, ElevatedLaunchError> {
    if crate::store_channel() {
        return Err(ElevatedLaunchError::Failed(
            "Standby elevation is disabled in the Store edition".into(),
        ));
    }
    // Held during the prompt, so two operations can't ask at the same time.
    let mut standby = STANDBY.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(running) = standby.as_mut()
        && running.process.is_running()
        && let Ok(worker) = running.start(secret_path)
    {
        return Ok(worker);
    }
    *standby = None;
    let mut started = Standby::launch(ask_windows)?;
    let worker = started
        .start(secret_path)
        .map_err(ElevatedLaunchError::Failed)?;
    *standby = Some(started);
    Ok(worker)
}

impl Standby {
    fn launch(ask_windows: bool) -> Result<Self, ElevatedLaunchError> {
        let failed = |error: String| ElevatedLaunchError::Failed(error);
        let unique = crate::ipc_random_hex(16).map_err(|error| failed(format!("{error:?}")))?;
        let name = format!("{PIPE_PREFIX}{unique}");
        let pipe = create_pipe(&name).map_err(|error| failed(error.to_string()))?;
        let process = crate::shell_launch_worker(&format!("--standby \"{name}\""), ask_windows)?;
        accept(&pipe, &process).map_err(failed)?;
        Ok(Self {
            pipe: BufReader::new(pipe),
            process,
        })
    }

    fn start(&mut self, secret_path: &Path) -> Result<ElevatedWorkerLaunch, String> {
        let mut line =
            serde_json::to_string(&secret_path.to_string_lossy()).map_err(|e| e.to_string())?;
        line.push('\n');
        self.pipe
            .get_mut()
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        let mut answer = String::new();
        self.pipe
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        let answer: serde_json::Value = serde_json::from_str(&answer)
            .map_err(|_| "the standby helper gave no answer".to_owned())?;
        let pid = answer
            .get("started")
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or_else(|| format!("the standby helper refused: {}", answer["refused"]))?;
        let process = open_process(pid).map_err(|e| e.to_string())?;
        Ok(ElevatedWorkerLaunch::from_handle(process))
    }
}

fn create_pipe(name: &str) -> std::io::Result<std::fs::File> {
    let name = registry_wide(name);
    // SAFETY: `name` is null-terminated and outlives the call. Null security
    // attributes give the pipe the default protection of this user. The result
    // is checked before it is used.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            std::ptr::null(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call above returned this handle, and nothing else owns it.
    Ok(unsafe { std::fs::File::from_raw_handle(handle.cast()) })
}

/// Waits for the process that was just started, and for no other.
fn accept(pipe: &std::fs::File, process: &ElevatedWorkerLaunch) -> Result<(), String> {
    let handle: HANDLE = pipe.as_raw_handle().cast();
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        // SAFETY: `pipe` owns a live server handle in non-blocking mode, so no
        // OVERLAPPED is needed and the call returns at once.
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) } != 0;
        // A non-blocking pipe reports the connection through this error.
        if !connected
            && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32)
        {
            break;
        }
        if Instant::now() >= deadline || !process.is_running() {
            return Err("the standby helper did not connect".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut client = 0u32;
    // SAFETY: both handles are live and `client` is writable for the call.
    let expected = unsafe {
        if GetNamedPipeClientProcessId(handle, &mut client) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        GetProcessId(process.process_handle)
    };
    if client == 0 || client != expected {
        return Err("another program answered instead of the standby helper".into());
    }
    let mode = PIPE_READMODE_BYTE | PIPE_WAIT;
    // SAFETY: `handle` is live and `mode` is readable for the call. The null
    // pointers leave the other settings alone.
    if unsafe { SetNamedPipeHandleState(handle, &mode, std::ptr::null(), std::ptr::null()) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

fn open_process(pid: u32) -> std::io::Result<OwnedHandle> {
    // SAFETY: the arguments are plain values and the result is checked.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call above returned this handle, and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.cast()) })
}

fn process_image(pid: u32) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let process = open_process(pid)?;
    let mut buffer = vec![0u16; 32_768];
    let mut length = buffer.len() as u32;
    // SAFETY: `process` owns a live handle. `length` holds the size of the
    // writable buffer and receives the number of characters written.
    if unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle().cast(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut length,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    buffer.truncate(length as usize);
    Ok(std::ffi::OsString::from_wide(&buffer).into())
}

/// The standby helper's side. Returns when WCleaner closes.
pub fn serve_standby(pipe_name: &str, vault: Option<&Path>) -> Result<(), String> {
    if crate::store_channel() {
        return Err("Standby elevation is disabled in the Store edition".into());
    }
    let unique = pipe_name.strip_prefix(PIPE_PREFIX).unwrap_or_default();
    if unique.len() != 32 || !unique.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not a WCleaner standby pipe".into());
    }
    let pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        // The other side may learn who this is, but not act with its rights.
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(pipe_name)
        .map_err(|error| format!("standby pipe unavailable: {error}"))?;
    let mut server = 0u32;
    // SAFETY: `pipe` owns a live handle and `server` is writable for the call.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle().cast(), &mut server) } == 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let helper = std::env::current_exe().map_err(|error| error.to_string())?;
    let owner = process_image(server).map_err(|error| error.to_string())?;
    if !same_folder(&owner, &helper) {
        return Err("the standby pipe belongs to another program".into());
    }

    let mut pipe = BufReader::new(pipe);
    let mut workers: Vec<std::process::Child> = Vec::new();
    loop {
        let mut line = String::new();
        // An error means the other end is gone, like an empty read.
        if !matches!(pipe.read_line(&mut line), Ok(1..)) {
            return Ok(());
        }
        // Keep running helpers, so that Windows can't reuse their IDs.
        workers.retain_mut(|worker| matches!(worker.try_wait(), Ok(None)));
        let answer = match start_worker(&helper, &line, vault) {
            Ok(worker) => {
                let answer = serde_json::json!({"started": worker.id()});
                workers.push(worker);
                answer
            }
            Err(error) => serde_json::json!({"refused": error}),
        };
        if pipe
            .get_mut()
            .write_all(format!("{answer}\n").as_bytes())
            .is_err()
        {
            return Ok(());
        }
    }
}

fn same_folder(one: &Path, other: &Path) -> bool {
    let folder = |path: &Path| path.parent().and_then(|p| std::fs::canonicalize(p).ok());
    folder(one).is_some_and(|one| Some(one) == folder(other))
}

fn start_worker(
    helper: &Path,
    line: &str,
    vault: Option<&Path>,
) -> Result<std::process::Child, String> {
    let secret: String = serde_json::from_str(line).map_err(|_| "unreadable request")?;
    let secret = Path::new(&secret);
    if !is_secret_file(secret) {
        return Err("not a WCleaner session file".into());
    }
    let mut command = std::process::Command::new(helper);
    command.arg("--ipc").arg(secret);
    if let Some(vault) = vault {
        command.arg("--vault").arg(vault);
    }
    command
        .stdin(std::process::Stdio::null())
        .spawn()
        .map_err(|error| error.to_string())
}

/// Only a session file as `launch_authenticated_worker_session` names it.
fn is_secret_file(path: &Path) -> bool {
    path.is_absolute()
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("wcleaner-ipc-"))
            .and_then(|name| name.strip_suffix(".secret"))
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_session_files_and_standby_pipes_are_accepted() {
        assert!(is_secret_file(Path::new(
            r"C:\Temp\wcleaner-ipc-0a1b.secret"
        )));
        for path in [
            r"wcleaner-ipc-0a1b.secret",
            r"C:\Temp\wcleaner-ipc-.secret",
            r"C:\Temp\wcleaner-ipc-0a1b.secret --vault x",
            r"C:\Windows\win.ini",
            "",
        ] {
            assert!(!is_secret_file(Path::new(path)), "{path}");
        }
        for pipe in [
            r"\\elsewhere\pipe\wcleaner-standby-00000000000000000000000000000000",
            r"\\.\pipe\wcleaner-standby-short",
            r"C:\file",
        ] {
            let message = serve_standby(pipe, None).unwrap_err();
            assert!(message.contains(if crate::store_channel() {
                "disabled"
            } else {
                "not a"
            }));
        }
    }

    #[test]
    fn a_second_program_cannot_take_the_name_or_join() {
        let name = format!("{PIPE_PREFIX}{}", crate::ipc_random_hex(16).unwrap());
        let first = create_pipe(&name).unwrap();
        assert!(create_pipe(&name).is_err());
        let open = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name)
        };
        let _joined = open().unwrap();
        assert!(open().is_err());
        drop(first);
    }
}
