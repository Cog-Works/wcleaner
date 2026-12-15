#[cfg(windows)]
fn restore_point_unavailable_error(
    stage: &'static str,
    error: impl std::fmt::Display,
) -> RestorePointError {
    RestorePointError::Unavailable {
        stage,
        message: error.to_string(),
    }
}

#[cfg(windows)]
struct RestorePointComInitialization;

#[cfg(windows)]
impl Drop for RestorePointComInitialization {
    fn drop(&mut self) {
        // SAFETY: this guard is constructed only after a successful
        // CoInitializeEx call and is dropped at most once, balancing exactly
        // that initialization count.
        unsafe { windows::Win32::System::Com::CoUninitialize() };
    }
}

#[cfg(windows)]
fn initialize_restore_point_com() -> Result<RestorePointComInitialization, RestorePointError> {
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

    // SAFETY: no preexisting COM runtime state is required. A successful
    // initialization is balanced by RestorePointComInitialization::drop.
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
        .ok()
        .map_err(|error| restore_point_unavailable_error("com_initialize", error))?;
    if let Err(error) = initialize_restore_point_com_security_once() {
        // SAFETY: CoInitializeEx succeeded immediately above in this function,
        // so this balances that initialization when security setup fails.
        unsafe { CoUninitialize() };
        return Err(error);
    }
    Ok(RestorePointComInitialization)
}

#[cfg(windows)]
fn initialize_restore_point_com_security_once() -> Result<(), RestorePointError> {
    static SECURITY_RESULT: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    SECURITY_RESULT
        .get_or_init(|| initialize_restore_point_com_security().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|message| RestorePointError::Unavailable {
            stage: "com_security_initialize",
            message: message.clone(),
        })
        .map(|_| ())
}

#[cfg(windows)]
struct RestorePointLocalAcl(*mut windows::Win32::Security::ACL);

#[cfg(windows)]
impl Drop for RestorePointLocalAcl {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was returned by SetEntriesInAclW and is owned
            // by this guard. The guard is the only owner and drops it once with
            // the allocator required for ACL memory.
            unsafe {
                let _ = windows::Win32::Foundation::LocalFree(Some(
                    windows::Win32::Foundation::HLOCAL(self.0.cast()),
                ));
            }
        }
    }
}

#[cfg(windows)]
fn create_restore_point_well_known_sid(
    kind: windows::Win32::Security::WELL_KNOWN_SID_TYPE,
    buffer: &mut [u64; 9],
) -> Result<windows::Win32::Security::PSID, RestorePointError> {
    let mut size = (buffer.len() * std::mem::size_of::<u64>()) as u32;
    // SAFETY: `buffer` is aligned and 72 bytes long, exceeding
    // SECURITY_MAX_SID_SIZE (68). Windows writes the fixed-size well-known SID
    // into this live caller-owned buffer and does not retain the pointer.
    unsafe {
        windows::Win32::Security::CreateWellKnownSid(
            kind,
            None,
            Some(windows::Win32::Security::PSID(buffer.as_mut_ptr().cast())),
            &mut size,
        )
    }
    .map_err(|error| restore_point_unavailable_error("com_security_sid", error))?;
    Ok(windows::Win32::Security::PSID(buffer.as_mut_ptr().cast()))
}

#[cfg(windows)]
fn restore_point_com_explicit_access(
    sid: windows::Win32::Security::PSID,
) -> windows::Win32::Security::Authorization::EXPLICIT_ACCESS_W {
    use windows::Win32::Security::Authorization::{
        NO_MULTIPLE_TRUSTEE, SET_ACCESS, TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_W,
    };
    use windows::Win32::Security::NO_INHERITANCE;
    use windows::Win32::System::Com::{COM_RIGHTS_EXECUTE, COM_RIGHTS_EXECUTE_LOCAL};
    use windows::core::PWSTR;

    windows::Win32::Security::Authorization::EXPLICIT_ACCESS_W {
        grfAccessPermissions: COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_GROUP,
            ptstrName: PWSTR(sid.0.cast()),
        },
    }
}

#[cfg(windows)]
fn initialize_restore_point_com_security() -> Result<(), RestorePointError> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Security::Authorization::SetEntriesInAclW;
    use windows::Win32::Security::{
        InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR,
        SetSecurityDescriptorDacl, SetSecurityDescriptorGroup, SetSecurityDescriptorOwner,
        WinBuiltinAdministratorsSid, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
        WinSelfSid,
    };
    use windows::Win32::System::Com::{
        CoInitializeSecurity, EOAC_DISABLE_AAA, EOAC_NO_CUSTOM_MARSHAL,
        RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IDENTIFY,
    };
    use windows::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;

    let mut security_descriptor = SECURITY_DESCRIPTOR::default();
    let descriptor = PSECURITY_DESCRIPTOR(
        (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast::<core::ffi::c_void>(),
    );
    // SAFETY: `security_descriptor` is a live absolute SECURITY_DESCRIPTOR
    // output structure. The descriptor pointer remains valid for this function,
    // and the SID/ACL memory it references is kept alive through the
    // CoInitializeSecurity call.
    unsafe { InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) }
        .map_err(|error| restore_point_unavailable_error("com_security_descriptor", error))?;

    let mut administrators = [0u64; 9];
    let mut local_service = [0u64; 9];
    let mut network_service = [0u64; 9];
    let mut self_sid = [0u64; 9];
    let mut local_system = [0u64; 9];
    let administrators_sid =
        create_restore_point_well_known_sid(WinBuiltinAdministratorsSid, &mut administrators)?;
    let local_service_sid =
        create_restore_point_well_known_sid(WinLocalServiceSid, &mut local_service)?;
    let network_service_sid =
        create_restore_point_well_known_sid(WinNetworkServiceSid, &mut network_service)?;
    let self_sid = create_restore_point_well_known_sid(WinSelfSid, &mut self_sid)?;
    let local_system_sid =
        create_restore_point_well_known_sid(WinLocalSystemSid, &mut local_system)?;

    let entries = [
        restore_point_com_explicit_access(administrators_sid),
        restore_point_com_explicit_access(local_service_sid),
        restore_point_com_explicit_access(network_service_sid),
        restore_point_com_explicit_access(self_sid),
        restore_point_com_explicit_access(local_system_sid),
    ];
    let mut acl = std::ptr::null_mut();
    // SAFETY: `entries` is a live array of explicit access entries. Each
    // trustee points at a live fixed-size SID buffer. On success Windows
    // allocates a new ACL copy, which is then owned and freed by the guard.
    let acl_status = unsafe { SetEntriesInAclW(Some(&entries), None, &mut acl) };
    let acl = if acl.is_null() {
        None
    } else {
        Some(RestorePointLocalAcl(acl))
    };
    if acl_status != ERROR_SUCCESS {
        return Err(RestorePointError::Unavailable {
            stage: "com_security_acl",
            message: format!("SetEntriesInAclW returned {}", acl_status.0),
        });
    }
    let Some(acl) = acl else {
        return Err(RestorePointError::Unavailable {
            stage: "com_security_acl",
            message: "SetEntriesInAclW succeeded without returning an ACL".into(),
        });
    };

    // SAFETY: the descriptor is initialized and the Administrators SID buffer
    // outlives the CoInitializeSecurity call below.
    unsafe { SetSecurityDescriptorOwner(descriptor, Some(administrators_sid), false) }
        .map_err(|error| restore_point_unavailable_error("com_security_owner", error))?;
    // SAFETY: same descriptor and SID lifetime invariant as the owner call.
    unsafe { SetSecurityDescriptorGroup(descriptor, Some(administrators_sid), false) }
        .map_err(|error| restore_point_unavailable_error("com_security_group", error))?;
    // SAFETY: the ACL is a valid owned ACL returned by SetEntriesInAclW and
    // remains alive until after CoInitializeSecurity copies the descriptor.
    unsafe { SetSecurityDescriptorDacl(descriptor, true, Some(acl.0), false) }
        .map_err(|error| restore_point_unavailable_error("com_security_dacl", error))?;

    // SAFETY: this follows the Microsoft System Restore COM-security sample.
    // The explicit absolute security descriptor remains valid for the call and
    // grants only local COM execute rights to Administrators, LocalService,
    // NetworkService, the caller, and System. No activation or delegate-level
    // impersonation capability is granted.
    unsafe {
        CoInitializeSecurity(
            Some(descriptor),
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IDENTIFY,
            None,
            windows::Win32::System::Com::EOLE_AUTHENTICATION_CAPABILITIES(
                EOAC_DISABLE_AAA.0 | EOAC_NO_CUSTOM_MARSHAL.0,
            ),
            None,
        )
    }
    .map_err(|error| restore_point_unavailable_error("com_security_initialize", error))?;
    Ok(())
}

#[cfg(windows)]
struct RestorePointModule(windows::Win32::Foundation::HMODULE);

#[cfg(windows)]
impl Drop for RestorePointModule {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the module handle was returned by LoadLibraryExW and this
            // guard is its only owner, so the reference count is decremented
            // exactly once after all SRSetRestorePointW calls have completed.
            let _ = unsafe { windows::Win32::Foundation::FreeLibrary(self.0) };
        }
    }
}

#[cfg(windows)]
type SrSetRestorePointW = unsafe extern "system" fn(
    *const windows_sys::Win32::System::Restore::RESTOREPOINTINFOW,
    *mut windows_sys::Win32::System::Restore::STATEMGRSTATUS,
) -> windows_sys::core::BOOL;

#[cfg(windows)]
fn load_sr_set_restore_point() -> Result<(RestorePointModule, SrSetRestorePointW), RestorePointError>
{
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows::core::{s, w};

    // SAFETY: `srclient.dll` is the Microsoft-documented System Restore client
    // library. Loading it dynamically is required so unsupported/server SKUs
    // fail explicitly instead of through an unresolved load-time import.
    let module = unsafe { LoadLibraryExW(w!("srclient.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|error| restore_point_unavailable_error("load_srclient", error))?;
    let module = RestorePointModule(module);
    // SAFETY: `module` is a live library handle returned above. GetProcAddress
    // only reads the exported function address and does not mutate state.
    let procedure = unsafe { GetProcAddress(module.0, s!("SRSetRestorePointW")) };
    let Some(procedure) = procedure else {
        return Err(RestorePointError::Unavailable {
            stage: "resolve_srsetrestorepoint",
            message: "SRSetRestorePointW export is absent".into(),
        });
    };
    // SAFETY: SRSetRestorePointW has exactly the documented signature encoded
    // in the type alias. The module guard is returned with the pointer and
    // remains alive until after all calls through it complete.
    let function = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, SrSetRestorePointW>(procedure)
    };
    Ok((module, function))
}

#[cfg(windows)]
fn restore_point_enumeration_error(
    stage: &'static str,
    error: impl std::fmt::Display,
) -> RestorePointError {
    RestorePointError::Enumeration {
        stage,
        message: error.to_string(),
    }
}

#[cfg(windows)]
fn wmi_restore_point_string(
    object: &windows::Win32::System::Wmi::IWbemClassObject,
    property: windows::core::PCWSTR,
    property_name: &'static str,
) -> Result<String, RestorePointError> {
    use windows::Win32::System::Variant::{VARIANT, VT_EMPTY, VT_NULL};
    use windows::core::BSTR;

    let mut value = VARIANT::default();
    // SAFETY: `object` is a live WMI object returned by the query enumerator.
    // `value` is a valid VARIANT output location that outlives the call and is
    // dropped through the windows crate's VariantClear-backed Drop implementation.
    unsafe { object.Get(property, 0, &mut value, None, None) }
        .map_err(|error| restore_point_enumeration_error(property_name, error))?;
    if value.vt() == VT_EMPTY || value.vt() == VT_NULL {
        return Err(RestorePointError::Enumeration {
            stage: property_name,
            message: "required SystemRestore property was null".into(),
        });
    }
    let value = BSTR::try_from(&value)
        .map_err(|error| restore_point_enumeration_error(property_name, error))?;
    String::try_from(&value).map_err(|error| restore_point_enumeration_error(property_name, error))
}

#[cfg(windows)]
fn wmi_restore_point_u32(
    object: &windows::Win32::System::Wmi::IWbemClassObject,
    property: windows::core::PCWSTR,
    property_name: &'static str,
) -> Result<u32, RestorePointError> {
    use windows::Win32::System::Variant::{VARIANT, VT_EMPTY, VT_NULL};

    let mut value = VARIANT::default();
    // SAFETY: `object` is a live WMI object returned by the query enumerator.
    // `value` is a valid VARIANT output location that outlives the call and is
    // dropped through the windows crate's VariantClear-backed Drop implementation.
    unsafe { object.Get(property, 0, &mut value, None, None) }
        .map_err(|error| restore_point_enumeration_error(property_name, error))?;
    if value.vt() == VT_EMPTY || value.vt() == VT_NULL {
        return Err(RestorePointError::Enumeration {
            stage: property_name,
            message: "required SystemRestore property was null".into(),
        });
    }
    u32::try_from(&value).map_err(|error| restore_point_enumeration_error(property_name, error))
}

/// Enumerate System Restore inventory through the supported WMI
/// `root\default:SystemRestore` class. This is read-only; it is used to prove
/// whether the sequence returned by SRSetRestorePointW is a new visible point
/// or an existing point reused by the Windows throttling behavior.
#[cfg(windows)]
fn enumerate_restore_points()
-> Result<Vec<wcleaner_core::restore_point::RestorePointInventoryEntry>, RestorePointError> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
    use windows::Win32::System::Wmi::{
        WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE, WBEM_S_TIMEDOUT,
        WbemLocator,
    };
    use windows::core::{BSTR, PCWSTR, w};

    const MAX_RESTORE_POINT_OBJECTS: usize = 1024;
    const WMI_OBJECT_TIMEOUT_MS: i32 = 1_000;

    let _com = initialize_restore_point_com().map_err(|error| RestorePointError::Enumeration {
        stage: "com_initialize",
        message: error.to_string(),
    })?;
    // SAFETY: `WbemLocator` is the documented WMI locator CLSID. The in-proc
    // instance is created on this COM-initialized thread and the returned
    // interface is owned by the windows crate wrapper.
    let locator: windows::Win32::System::Wmi::IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
            .map_err(|error| restore_point_enumeration_error("wmi_locator", error))?;
    let empty = BSTR::default();
    let namespace = BSTR::from(r"ROOT\DEFAULT");
    // SAFETY: `locator` is live, the namespace and empty optional BSTRs remain
    // valid for the call, and no caller-owned context object is passed. The
    // returned services proxy is owned by its windows crate wrapper.
    let services =
        unsafe { locator.ConnectServer(&namespace, &empty, &empty, &empty, 0, &empty, None) }
            .map_err(|error| restore_point_enumeration_error("wmi_connect", error))?;
    // SAFETY: `services` is a live local WMI proxy. The blanket applies
    // only to this proxy and uses the standard impersonation level needed
    // for the read-only local query; no authentication delegation is enabled.
    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|error| restore_point_enumeration_error("wmi_proxy_security", error))?;
    let query_language = BSTR::from("WQL");
    let query_text = BSTR::from(
        "SELECT Description, RestorePointType, EventType, SequenceNumber, CreationTime FROM SystemRestore",
    );
    // SAFETY: `services` is a live authenticated WMI proxy and both BSTR
    // arguments remain valid for the call. The forward-only enumerator returned
    // on success is owned by its windows crate wrapper.
    let query = unsafe {
        services.ExecQuery(
            &query_language,
            &query_text,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|error| restore_point_enumeration_error("wmi_query", error))?;
    let mut entries = Vec::new();
    loop {
        let mut objects = [None];
        let mut returned = 0u32;
        // SAFETY: `objects` is a valid one-element output array and
        // `returned` is a valid output pointer. Any returned interface is
        // owned by the array and dropped exactly once by the windows crate.
        let status = unsafe { query.Next(WMI_OBJECT_TIMEOUT_MS, &mut objects, &mut returned) };
        if status.is_err() {
            return Err(restore_point_enumeration_error(
                "wmi_enumerate",
                status.message(),
            ));
        }
        if status.0 == WBEM_S_TIMEDOUT.0 {
            return Err(RestorePointError::Enumeration {
                stage: "wmi_enumerate",
                message: "timed out waiting for SystemRestore inventory".into(),
            });
        }
        if status.0 == WBEM_S_FALSE.0 {
            break;
        }
        if returned == 0 {
            return Err(RestorePointError::Enumeration {
                stage: "wmi_enumerate",
                message: "WMI returned success without an object or end-of-inventory status".into(),
            });
        }
        let object = objects[0]
            .take()
            .ok_or_else(|| RestorePointError::Enumeration {
                stage: "wmi_enumerate",
                message: "WMI reported an object without returning it".into(),
            })?;
        entries.push(wcleaner_core::restore_point::RestorePointInventoryEntry {
            description: wmi_restore_point_string(&object, w!("Description"), "description")?,
            restore_point_type: wmi_restore_point_u32(
                &object,
                w!("RestorePointType"),
                "restore_point_type",
            )?,
            event_type: wmi_restore_point_u32(&object, w!("EventType"), "event_type")?,
            sequence_number: wmi_restore_point_u32(
                &object,
                w!("SequenceNumber"),
                "sequence_number",
            )?,
            creation_time: wmi_restore_point_string(&object, w!("CreationTime"), "creation_time")?,
        });
        if entries.len() > MAX_RESTORE_POINT_OBJECTS {
            return Err(RestorePointError::Enumeration {
                stage: "wmi_enumerate",
                message: "SystemRestore object count exceeded the bounded inventory limit".into(),
            });
        }
    }
    entries.sort_by_key(|entry| entry.sequence_number);
    Ok(entries)
}

#[derive(Debug, thiserror::Error)]
pub enum RestorePointError {
    #[error("restore point description is too long")]
    DescriptionTooLong,
    #[error("restore point {stage} call failed: {message} (os error {raw_os_error}, {kind})")]
    Api {
        stage: &'static str,
        message: String,
        raw_os_error: u32,
        kind: wcleaner_core::restore_point::RestorePointFailureKind,
    },
    #[error("restore point {stage} returned status {status} ({kind})")]
    Status {
        stage: &'static str,
        status: u32,
        kind: wcleaner_core::restore_point::RestorePointFailureKind,
    },
    #[error("restore point {stage} is unavailable: {message}")]
    Unavailable {
        stage: &'static str,
        message: String,
    },
    #[error("restore point enumeration {stage} failed: {message}")]
    Enumeration {
        stage: &'static str,
        message: String,
    },
}

#[cfg(windows)]
fn create_uninstall_restore_point_api(
    description: &str,
) -> Result<wcleaner_core::restore_point::RestorePointApiReceipt, RestorePointError> {
    use windows_sys::Win32::System::Restore::{
        APPLICATION_UNINSTALL, BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE, RESTOREPOINTINFOW,
        STATEMGRSTATUS,
    };

    let (_module, sr_set_restore_point) = load_sr_set_restore_point()?;
    let description_wide = restore_point_description(description)?;
    let begin = RESTOREPOINTINFOW {
        dwEventType: BEGIN_SYSTEM_CHANGE,
        dwRestorePtType: APPLICATION_UNINSTALL,
        llSequenceNumber: 0,
        szDescription: description_wide,
    };
    let mut status = STATEMGRSTATUS::default();
    // SAFETY: `begin` and `status` are valid, correctly sized output/input
    // structures that outlive the call. The description is a fixed-size
    // null-terminated UTF-16 array inside `begin`.
    let ok = unsafe { sr_set_restore_point(&begin, &mut status) };
    if ok == 0 {
        return Err(restore_point_api_error("begin", status.nStatus));
    }
    if status.nStatus != 0 {
        return Err(RestorePointError::Status {
            stage: "begin",
            status: status.nStatus,
            kind: wcleaner_core::restore_point::classify_restore_point_status(status.nStatus),
        });
    }
    let sequence_number = status.llSequenceNumber;

    let end = RESTOREPOINTINFOW {
        dwEventType: END_SYSTEM_CHANGE,
        dwRestorePtType: APPLICATION_UNINSTALL,
        llSequenceNumber: sequence_number,
        szDescription: description_wide,
    };
    let mut end_status = STATEMGRSTATUS::default();
    // SAFETY: `end` and `end_status` are valid, correctly sized structures
    // that outlive the call; the sequence number was returned by begin.
    let ok = unsafe { sr_set_restore_point(&end, &mut end_status) };
    if ok == 0 {
        return Err(restore_point_api_error("end", end_status.nStatus));
    }
    if end_status.nStatus != 0 {
        return Err(RestorePointError::Status {
            stage: "end",
            status: end_status.nStatus,
            kind: wcleaner_core::restore_point::classify_restore_point_status(end_status.nStatus),
        });
    }
    Ok(wcleaner_core::restore_point::RestorePointApiReceipt {
        sequence_number,
        begin_status: status.nStatus,
        end_status: end_status.nStatus,
    })
}

/// Request a restore point and independently verify that a new visible point
/// was enumerated. A successful API status is intentionally insufficient
/// because Windows may reuse the previous sequence inside its throttling window.
#[cfg(windows)]
pub fn create_uninstall_restore_point_verified(
    description: &str,
) -> Result<wcleaner_core::restore_point::RestorePointCreationReport, RestorePointError> {
    const ENUMERATION_ATTEMPTS: u32 = 5;
    const ENUMERATION_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

    let _com = initialize_restore_point_com()?;
    // Even when the before snapshot is unavailable, still request the point:
    // the default policy will stop at `requested_unverified`, while an explicit
    // fallback at least gets the best-effort protection Windows can create.
    let (before, before_error) = match enumerate_restore_points() {
        Ok(entries) => (Some(entries), None),
        Err(error) => (None, Some(format!("before inventory: {error}"))),
    };
    let receipt = create_uninstall_restore_point_api(description)?;

    let mut after = None;
    let mut after_error = None;
    let mut attempts = 0u32;
    for attempt in 0..ENUMERATION_ATTEMPTS {
        attempts += 1;
        match enumerate_restore_points() {
            Ok(entries) => {
                let assessment = wcleaner_core::restore_point::assess_restore_point_creation(
                    description,
                    receipt,
                    before.as_deref(),
                    Some(&entries),
                    attempts,
                    None,
                );
                let terminal = assessment.status
                    != wcleaner_core::restore_point::RestorePointRequestStatus::RequestedUnverified;
                after = Some(entries);
                if terminal {
                    break;
                }
            }
            Err(error) => {
                after_error = Some(format!("after inventory: {error}"));
            }
        }
        if attempt + 1 < ENUMERATION_ATTEMPTS {
            std::thread::sleep(ENUMERATION_RETRY_DELAY);
        }
    }

    let mut enumeration_errors = Vec::new();
    if let Some(error) = before_error {
        enumeration_errors.push(error);
    }
    if after.is_none()
        && let Some(error) = after_error
    {
        enumeration_errors.push(error);
    }
    let enumeration_error = if enumeration_errors.is_empty() {
        None
    } else {
        Some(enumeration_errors.join("; "))
    };
    Ok(wcleaner_core::restore_point::assess_restore_point_creation(
        description,
        receipt,
        before.as_deref(),
        after.as_deref(),
        attempts,
        enumeration_error,
    ))
}

#[cfg(not(windows))]
pub fn create_uninstall_restore_point_verified(
    _description: &str,
) -> Result<wcleaner_core::restore_point::RestorePointCreationReport, RestorePointError> {
    Err(RestorePointError::Unavailable {
        stage: "platform",
        message: "System Restore is Windows-only".into(),
    })
}

pub(crate) fn restore_point_description(
    description: &str,
) -> Result<[u16; 256], RestorePointError> {
    let mut output = [0u16; 256];
    let units = description.encode_utf16().collect::<Vec<_>>();
    if units.len() >= output.len() {
        return Err(RestorePointError::DescriptionTooLong);
    }
    output[..units.len()].copy_from_slice(&units);
    Ok(output)
}

#[cfg(windows)]
fn restore_point_api_error(stage: &'static str, status: u32) -> RestorePointError {
    if status != 0 {
        return RestorePointError::Status {
            stage,
            status,
            kind: wcleaner_core::restore_point::classify_restore_point_status(status),
        };
    }
    // SAFETY: GetLastError must be called before another Windows API call can
    // overwrite the thread error state; it is called immediately by this
    // helper after the failed restore-point API call.
    let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    RestorePointError::Api {
        stage,
        message: if error == 0 {
            "SRSetRestorePointW failed without a status or last-error code".into()
        } else {
            std::io::Error::from_raw_os_error(error as i32).to_string()
        },
        raw_os_error: error,
        kind: wcleaner_core::restore_point::classify_restore_point_os_error(error),
    }
}
