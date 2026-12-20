//! Elevated Windows Guard Service Client/IPC Substrate (`src/security/guard_service.rs`).
//!
//! Provides a hardened named-pipe (`\\.\pipe\AgentOctopusGuardSvc`) protocol with
//! SDDL DACL restriction (`SYSTEM`, `Administrators`, and the authorized AgentOctopus
//! user SID) plus mutual session-nonce HMAC-SHA256 authentication.
//!
//! When `octopus-guard-svc` is installed and running as `NT AUTHORITY\SYSTEM`,
//! de-elevated `start.exe` / `octopus.exe` processes can:
//! - Query live `FwpmFilterEnum0` WFP filter read-back counts (`query_guard_wfp_filter_count`)
//! - Request `NetworkIsolationSetAppContainerConfig` loopback exemptions (`request_appcontainer_loopback_exemption`)
//! - Stream real-time Windows ETW events (`query_guard_etw_events`)
//! - Apply/disarm WFP virtual-patch or KillSwitch rules when authorized.

use crate::security::identity::{constant_time_eq_hex, hmac_sha256};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Windows Service name for the optional elevated guard service.
pub const GUARD_SERVICE_NAME: &str = "octopus-guard-svc";
/// Hardened local named-pipe endpoint exposed by `octopus-guard-svc`.
pub const GUARD_PIPE_PATH: &str = r"\\.\pipe\AgentOctopusGuardSvc";

const MAX_PIPE_FRAME_BYTES: usize = 256 * 1024;

/// Live OS read-back snapshot returned by [`probe_guard_service_readback`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardReadbackSnapshot {
    pub service_installed: bool,
    pub pipe_connected: bool,
    pub wfp_active_filter_count: usize,
    pub etw_session_active: bool,
    pub appcontainer_loopback_ready: bool,
    pub detail: String,
}

impl Default for GuardReadbackSnapshot {
    fn default() -> Self {
        Self {
            service_installed: false,
            pipe_connected: false,
            wfp_active_filter_count: 0,
            etw_session_active: false,
            appcontainer_loopback_ready: false,
            detail: "octopus-guard-svc not connected".to_string(),
        }
    }
}

/// Real-time Windows ETW event captured by `octopus-guard-svc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardEtwEvent {
    pub pid: u32,
    pub kind: String,
    pub detail: String,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuardPipeRequest {
    Ping,
    GetWfpReadback,
    QueryEtwEvents {
        max_events: usize,
    },
    SetAppContainerLoopback {
        package_moniker: String,
        sid_str: String,
    },
    ApplyWfpVirtualPatch {
        preserved_ports: Vec<u16>,
    },
    DisarmWfpVirtualPatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPipeResponse {
    pub ok: bool,
    pub wfp_active_filter_count: usize,
    pub etw_session_active: bool,
    pub appcontainer_loopback_ready: bool,
    pub loopback_exemption_granted: bool,
    pub etw_events: Vec<GuardEtwEvent>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PipeChallenge {
    server_nonce_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedPipeRequestEnvelope {
    client_nonce_hex: String,
    payload_json: String,
    hmac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedPipeResponseEnvelope {
    payload_json: String,
    hmac_hex: String,
}

/// Trait implemented by `octopus_guard_svc` (and test servers) to service authenticated pipe calls.
pub trait GuardServiceHandler: Send + Sync {
    fn handle_request(&self, req: GuardPipeRequest) -> GuardPipeResponse;
}

/// Canonical directory holding the `octopus-guard-svc` HMAC key and allowed user SID.
#[must_use]
pub fn guard_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(pd).join("AgentOctopus")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/agent-octopus")
    }
}

/// Canonical path to the 32-byte HMAC shared secret for pipe authentication.
#[must_use]
pub fn guard_hmac_key_path() -> PathBuf {
    #[cfg(test)]
    if let Ok(p) = std::env::var("AGENT_OCTOPUS_GUARD_KEY_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    guard_state_dir().join("guard_svc_hmac.key")
}

/// Canonical path storing the authorized AgentOctopus user SID for pipe/key ACLs.
#[must_use]
pub fn guard_allowed_sid_path() -> PathBuf {
    guard_state_dir().join("guard_allowed_user.sid")
}

fn check_no_symlink_file_or_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked guard state directory '{}'",
                    parent.display()
                ));
            }
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked guard key path '{}'",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Loads the 32-byte HMAC secret key from disk (fail-closed if missing, symlinked, or malformed).
pub fn load_guard_hmac_key_from(path: &Path) -> Result<[u8; 32], String> {
    check_no_symlink_file_or_parent(path)?;
    let raw = std::fs::read(path)
        .map_err(|e| format!("failed reading guard HMAC key '{}': {}", path.display(), e))?;
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    if raw.len() >= 64 {
        let text = String::from_utf8_lossy(&raw);
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            if let Ok(decoded) = hex::decode(trimmed) {
                if decoded.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&decoded);
                    return Ok(key);
                }
            }
        }
    }
    Err(format!(
        "invalid guard HMAC key length at '{}'",
        path.display()
    ))
}

/// Provisions (or verifies) the guard service HMAC key and allowed user SID file.
/// Should be invoked during `octopus service install-guard` or service startup.
pub fn provision_guard_hmac_key(
    key_path: &Path,
    allowed_user_sid: Option<&str>,
) -> Result<[u8; 32], String> {
    check_no_symlink_file_or_parent(key_path)?;
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating guard state dir: {e}"))?;
        #[cfg(windows)]
        let _ = apply_guard_file_sddl(parent, allowed_user_sid, true);
    }

    if key_path.exists() {
        let key = load_guard_hmac_key_from(key_path)?;
        #[cfg(windows)]
        let _ = apply_guard_file_sddl(key_path, allowed_user_sid, false);
        if let Some(sid) = allowed_user_sid.filter(|s| is_valid_win32_sid_str(s)) {
            let sid_path = guard_allowed_sid_path();
            let _ = std::fs::write(&sid_path, sid);
            #[cfg(windows)]
            let _ = apply_guard_file_sddl(&sid_path, Some(sid), false);
        }
        return Ok(key);
    }

    let key: [u8; 32] = rand::random();
    std::fs::write(key_path, key).map_err(|e| format!("failed writing guard HMAC key: {e}"))?;
    #[cfg(windows)]
    let _ = apply_guard_file_sddl(key_path, allowed_user_sid, false);
    if let Some(sid) = allowed_user_sid.filter(|s| is_valid_win32_sid_str(s)) {
        let sid_path = guard_allowed_sid_path();
        let _ = std::fs::write(&sid_path, sid);
        #[cfg(windows)]
        let _ = apply_guard_file_sddl(&sid_path, Some(sid), false);
    }
    Ok(key)
}

/// Validates a Win32 SID string (`S-1-...`) before embedding into an SDDL descriptor.
#[must_use]
pub fn is_valid_win32_sid_str(sid: &str) -> bool {
    let trimmed = sid.trim();
    if !trimmed.starts_with("S-1-") || trimmed.len() > 128 {
        return false;
    }
    trimmed[4..]
        .split('-')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Builds the hardened SDDL DACL restricting pipe access to `SYSTEM`, `Administrators`,
/// and (when provided) the authorized AgentOctopus user SID.
#[must_use]
pub fn build_guard_pipe_sddl(allowed_user_sid: Option<&str>) -> String {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)");
    if let Some(sid) = allowed_user_sid.map(str::trim) {
        if is_valid_win32_sid_str(sid) {
            sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
        }
    }
    sddl
}

/// Reads the persisted authorized user SID (if provisioned), falling back to current token SID.
#[must_use]
pub fn resolve_authorized_user_sid() -> Option<String> {
    let sid_path = guard_allowed_sid_path();
    if check_no_symlink_file_or_parent(&sid_path).is_ok() {
        if let Ok(raw) = std::fs::read_to_string(&sid_path) {
            let trimmed = raw.trim().to_string();
            if is_valid_win32_sid_str(&trimmed) {
                return Some(trimmed);
            }
        }
    }
    current_process_user_sid()
}

/// Returns the current process token user SID string (`S-1-5-21-...`) on Windows.
#[must_use]
pub fn current_process_user_sid() -> Option<String> {
    #[cfg(windows)]
    {
        use crate::security::windows_sandbox::win32;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;

        #[repr(C)]
        #[allow(non_snake_case)]
        struct TOKEN_USER {
            User: win32::SID_AND_ATTRIBUTES,
        }

        let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        if unsafe { win32::OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }
        let mut needed: u32 = 0;
        unsafe {
            win32::GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 || needed > 4096 {
            unsafe { CloseHandle(token) };
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            win32::GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return None;
        }
        let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        if tu.User.Sid.is_null() {
            return None;
        }
        let mut sid_w: win32::PWSTR = std::ptr::null_mut();
        if unsafe { win32::ConvertSidToStringSidW(tu.User.Sid, &mut sid_w) } == 0 || sid_w.is_null()
        {
            return None;
        }
        let mut len = 0usize;
        unsafe {
            while *sid_w.add(len) != 0 {
                len += 1;
            }
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, len));
            win32::LocalFree(sid_w as *mut std::ffi::c_void);
            Some(out)
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn apply_sddl_to_path(target: &Path, sddl: &str) -> Result<(), String> {
    use crate::security::windows_sandbox::win32;

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;

    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut p_sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut sd_size: u32 = 0;
    if unsafe {
        win32::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut p_sd,
            &mut sd_size,
        )
    } == 0
        || p_sd.is_null()
    {
        return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
    }

    let mut dacl_present: win32::BOOL = 0;
    let mut p_dacl: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut dacl_defaulted: win32::BOOL = 0;
    let ok = unsafe {
        win32::GetSecurityDescriptorDacl(p_sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
    };
    if ok == 0 || dacl_present == 0 {
        unsafe { win32::LocalFree(p_sd) };
        return Err("GetSecurityDescriptorDacl failed".to_string());
    }

    use std::os::windows::ffi::OsStrExt;
    let mut wide_path: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe {
        win32::SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_dacl,
            std::ptr::null_mut(),
        )
    };
    unsafe { win32::LocalFree(p_sd) };
    if rc != 0 {
        return Err(format!("SetNamedSecurityInfoW failed: Win32 error {rc}"));
    }
    Ok(())
}

#[cfg(windows)]
fn apply_guard_file_sddl(
    target: &Path,
    allowed_user_sid: Option<&str>,
    is_dir: bool,
) -> Result<(), String> {
    let mut sddl = String::from("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)");
    if let Some(sid) = allowed_user_sid.map(str::trim) {
        if is_valid_win32_sid_str(sid) {
            if is_dir {
                sddl.push_str(&format!("(A;OICI;GR;;;{sid})"));
            } else {
                sddl.push_str(&format!("(A;;GR;;;{sid})"));
            }
        }
    }
    apply_sddl_to_path(target, &sddl)
}

/// Applies a protected DACL for the elevated `octopus-guard-svc.exe` installation
/// under `%ProgramFiles%`: `SYSTEM` + `Administrators` full control,
/// `Authenticated Users` read/execute only, zero unprivileged write access.
#[cfg(windows)]
pub fn apply_hardened_program_files_guard_acl(target: &Path, is_dir: bool) -> Result<(), String> {
    check_no_symlink_file_or_parent(target)?;
    let sddl = if is_dir {
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"
    } else {
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;AU)"
    };
    apply_sddl_to_path(target, sddl)
}

fn compute_request_hmac(
    key: &[u8; 32],
    server_nonce_hex: &str,
    client_nonce_hex: &str,
    payload_json: &str,
) -> String {
    let msg = format!(
        "GUARD_REQ_V1:{}:{}:{}",
        server_nonce_hex, client_nonce_hex, payload_json
    );
    hex::encode(hmac_sha256(key, msg.as_bytes()))
}

fn compute_response_hmac(
    key: &[u8; 32],
    server_nonce_hex: &str,
    client_nonce_hex: &str,
    payload_json: &str,
) -> String {
    let msg = format!(
        "GUARD_RESP_V1:{}:{}:{}",
        client_nonce_hex, server_nonce_hex, payload_json
    );
    hex::encode(hmac_sha256(key, msg.as_bytes()))
}

/// Verifies and serves one framed challenge/response exchange over any `Read + Write` stream.
pub fn serve_authenticated_pipe_session<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    key: &[u8; 32],
    handler: &dyn GuardServiceHandler,
) -> Result<(), String> {
    let server_nonce: [u8; 16] = rand::random();
    let server_nonce_hex = hex::encode(server_nonce);
    let challenge = PipeChallenge {
        server_nonce_hex: server_nonce_hex.clone(),
    };
    write_framed_json(stream, &challenge)?;

    let env: SignedPipeRequestEnvelope = read_framed_json(stream)?;
    if env.client_nonce_hex.len() < 16 || env.client_nonce_hex.len() > 128 {
        return Err("invalid client_nonce_hex".to_string());
    }
    let expected_hmac = compute_request_hmac(
        key,
        &server_nonce_hex,
        &env.client_nonce_hex,
        &env.payload_json,
    );
    if !constant_time_eq_hex(&expected_hmac, &env.hmac_hex) {
        let fail_resp = GuardPipeResponse {
            ok: false,
            wfp_active_filter_count: 0,
            etw_session_active: false,
            appcontainer_loopback_ready: false,
            loopback_exemption_granted: false,
            etw_events: Vec::new(),
            detail: "GUARD_AUTH_FAILED: request HMAC verification failed".to_string(),
        };
        let payload_json = serde_json::to_string(&fail_resp)
            .map_err(|e| format!("failed serializing auth error: {e}"))?;
        let resp_hmac =
            compute_response_hmac(key, &server_nonce_hex, &env.client_nonce_hex, &payload_json);
        let _ = write_framed_json(
            stream,
            &SignedPipeResponseEnvelope {
                payload_json,
                hmac_hex: resp_hmac,
            },
        );
        return Err("GUARD_AUTH_FAILED: invalid request HMAC".to_string());
    }

    let req: GuardPipeRequest = serde_json::from_str(&env.payload_json)
        .map_err(|e| format!("invalid GuardPipeRequest JSON: {e}"))?;
    let resp = handler.handle_request(req);
    let payload_json = serde_json::to_string(&resp)
        .map_err(|e| format!("failed serializing GuardPipeResponse: {e}"))?;
    let resp_hmac =
        compute_response_hmac(key, &server_nonce_hex, &env.client_nonce_hex, &payload_json);
    write_framed_json(
        stream,
        &SignedPipeResponseEnvelope {
            payload_json,
            hmac_hex: resp_hmac,
        },
    )
}

/// Executes one authenticated challenge/response client call over any `Read + Write` stream.
pub fn call_authenticated_pipe_session<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    key: &[u8; 32],
    req: &GuardPipeRequest,
) -> Result<GuardPipeResponse, String> {
    let challenge: PipeChallenge = read_framed_json(stream)?;
    if challenge.server_nonce_hex.len() < 16 || challenge.server_nonce_hex.len() > 128 {
        return Err("invalid server_nonce_hex".to_string());
    }
    let client_nonce: [u8; 16] = rand::random();
    let client_nonce_hex = hex::encode(client_nonce);
    let payload_json =
        serde_json::to_string(req).map_err(|e| format!("failed serializing request: {e}"))?;
    let hmac_hex = compute_request_hmac(
        key,
        &challenge.server_nonce_hex,
        &client_nonce_hex,
        &payload_json,
    );
    write_framed_json(
        stream,
        &SignedPipeRequestEnvelope {
            client_nonce_hex: client_nonce_hex.clone(),
            payload_json,
            hmac_hex,
        },
    )?;

    let resp_env: SignedPipeResponseEnvelope = read_framed_json(stream)?;
    let expected_resp_hmac = compute_response_hmac(
        key,
        &challenge.server_nonce_hex,
        &client_nonce_hex,
        &resp_env.payload_json,
    );
    if !constant_time_eq_hex(&expected_resp_hmac, &resp_env.hmac_hex) {
        return Err("GUARD_AUTH_FAILED: response HMAC verification failed".to_string());
    }
    serde_json::from_str::<GuardPipeResponse>(&resp_env.payload_json)
        .map_err(|e| format!("failed parsing GuardPipeResponse JSON: {e}"))
}

fn write_framed_json<W: std::io::Write, T: Serialize>(
    writer: &mut W,
    val: &T,
) -> Result<(), String> {
    let json = serde_json::to_vec(val).map_err(|e| format!("json serialize error: {e}"))?;
    if json.len() > MAX_PIPE_FRAME_BYTES {
        return Err(format!("pipe frame too large: {} bytes", json.len()));
    }
    let len_bytes = (json.len() as u32).to_le_bytes();
    writer
        .write_all(&len_bytes)
        .map_err(|e| format!("pipe write length error: {e}"))?;
    writer
        .write_all(&json)
        .map_err(|e| format!("pipe write payload error: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("pipe flush error: {e}"))?;
    Ok(())
}

fn read_framed_json<R: std::io::Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("pipe read length error: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PIPE_FRAME_BYTES {
        return Err(format!("invalid pipe frame length: {len}"));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| format!("pipe read payload error: {e}"))?;
    serde_json::from_slice(&payload).map_err(|e| format!("pipe JSON decode error: {e}"))
}

#[cfg(windows)]
mod win_pipe {
    use super::*;
    use crate::security::windows_sandbox::win32;
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::io::FromRawHandle;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

    const PIPE_CONNECT_TIMEOUT_MS: u32 = 250;
    const PIPE_IO_TIMEOUT_MS: u32 = 10_000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_IO_PENDING: u32 = 997;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SECURITY_ATTRIBUTES {
        nLength: u32,
        lpSecurityDescriptor: *mut c_void,
        bInheritHandle: i32,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct OVERLAPPED {
        Internal: usize,
        InternalHigh: usize,
        Offset: u32,
        OffsetHigh: u32,
        hEvent: HANDLE,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *const c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: HANDLE,
        ) -> HANDLE;
        fn WaitNamedPipeW(lpNamedPipeName: *const u16, nTimeOut: u32) -> i32;
        fn CreateNamedPipeW(
            lpName: *const u16,
            dwOpenMode: u32,
            dwPipeMode: u32,
            nMaxInstances: u32,
            nOutBufferSize: u32,
            nInBufferSize: u32,
            nDefaultTimeOut: u32,
            lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
        ) -> HANDLE;
        fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: *mut OVERLAPPED) -> i32;
        fn DisconnectNamedPipe(hNamedPipe: HANDLE) -> i32;
        fn CreateEventW(
            lpEventAttributes: *const c_void,
            bManualReset: i32,
            bInitialState: i32,
            lpName: *const u16,
        ) -> HANDLE;
        fn ResetEvent(hEvent: HANDLE) -> i32;
        fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: u32) -> u32;
        fn GetOverlappedResult(
            hFile: HANDLE,
            lpOverlapped: *const OVERLAPPED,
            lpNumberOfBytesTransferred: *mut u32,
            bWait: i32,
        ) -> i32;
        fn CancelIoEx(hFile: HANDLE, lpOverlapped: *const OVERLAPPED) -> i32;
        fn ReadFile(
            hFile: HANDLE,
            lpBuffer: *mut u8,
            nNumberOfBytesToRead: u32,
            lpNumberOfBytesRead: *mut u32,
            lpOverlapped: *mut OVERLAPPED,
        ) -> i32;
        fn WriteFile(
            hFile: HANDLE,
            lpBuffer: *const u8,
            nNumberOfBytesToWrite: u32,
            lpNumberOfBytesWritten: *mut u32,
            lpOverlapped: *mut OVERLAPPED,
        ) -> i32;
        fn FlushFileBuffers(hFile: HANDLE) -> i32;
    }

    pub fn connect_pipe_sync(pipe_path: &str) -> Result<File, String> {
        let wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
        for attempt in 0..2 {
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                return Ok(unsafe { File::from_raw_handle(h as _) });
            }
            let err = unsafe { win32::GetLastError() };
            if err == ERROR_PIPE_BUSY && attempt == 0 {
                let _ = unsafe { WaitNamedPipeW(wide.as_ptr(), PIPE_CONNECT_TIMEOUT_MS) };
                continue;
            }
            return Err(format!(
                "failed connecting to pipe '{}' (Win32 error {})",
                pipe_path, err
            ));
        }
        Err(format!("timed out connecting to pipe '{}'", pipe_path))
    }

    pub fn create_hardened_pipe_instance(
        pipe_path: &str,
        sddl: &str,
        first_instance: bool,
    ) -> Result<HANDLE, String> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut p_sd: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            win32::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &mut p_sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || p_sd.is_null() {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed for '{}'",
                pipe_path
            ));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: p_sd,
            bInheritHandle: 0,
        };
        let wide_name: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
        let open_mode = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first_instance {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                pipe_mode,
                16,
                64 * 1024,
                64 * 1024,
                5000,
                &sa,
            )
        };
        unsafe { win32::LocalFree(p_sd) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let err = unsafe { win32::GetLastError() };
            return Err(format!(
                "CreateNamedPipeW('{}') failed (Win32 error {})",
                pipe_path, err
            ));
        }
        Ok(handle)
    }

    pub fn wait_for_pipe_connection(
        pipe_handle: HANDLE,
        stop_flag: &AtomicBool,
    ) -> Result<bool, String> {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err("CreateEventW failed for ConnectNamedPipe".to_string());
        }
        let mut ov = OVERLAPPED {
            Internal: 0,
            InternalHigh: 0,
            Offset: 0,
            OffsetHigh: 0,
            hEvent: event,
        };
        let ok = unsafe { ConnectNamedPipe(pipe_handle, &mut ov) };
        if ok != 0 {
            unsafe { CloseHandle(event) };
            return Ok(true);
        }
        let err = unsafe { win32::GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(event) };
            return Ok(true);
        }
        if err != ERROR_IO_PENDING {
            unsafe { CloseHandle(event) };
            return Err(format!("ConnectNamedPipe failed (Win32 error {err})"));
        }

        loop {
            let wait_rc = unsafe { WaitForSingleObject(event, 100) };
            if wait_rc == WAIT_OBJECT_0 {
                let mut dummy: u32 = 0;
                let got = unsafe { GetOverlappedResult(pipe_handle, &ov, &mut dummy, 0) };
                unsafe { CloseHandle(event) };
                if got != 0 {
                    return Ok(true);
                }
                let gerr = unsafe { win32::GetLastError() };
                return Err(format!(
                    "GetOverlappedResult(ConnectNamedPipe) failed (Win32 error {gerr})"
                ));
            }
            if wait_rc == WAIT_TIMEOUT {
                if stop_flag.load(Ordering::SeqCst) {
                    unsafe {
                        let _ = CancelIoEx(pipe_handle, &ov);
                        let _ = WaitForSingleObject(event, 250);
                        CloseHandle(event);
                    }
                    return Ok(false);
                }
                continue;
            }
            unsafe {
                let _ = CancelIoEx(pipe_handle, &ov);
                CloseHandle(event);
            }
            return Err(format!(
                "WaitForSingleObject(ConnectNamedPipe) failed ({wait_rc})"
            ));
        }
    }

    struct OverlappedPipeStream {
        handle: HANDLE,
        event: HANDLE,
    }

    impl OverlappedPipeStream {
        fn new(handle: HANDLE) -> Result<Self, String> {
            let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if event.is_null() {
                return Err("CreateEventW failed for OverlappedPipeStream".to_string());
            }
            Ok(Self { handle, event })
        }
    }

    impl Drop for OverlappedPipeStream {
        fn drop(&mut self) {
            unsafe {
                let _ = FlushFileBuffers(self.handle);
                let _ = DisconnectNamedPipe(self.handle);
                CloseHandle(self.event);
                CloseHandle(self.handle);
            }
        }
    }

    impl Read for OverlappedPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            unsafe { ResetEvent(self.event) };
            let mut ov = OVERLAPPED {
                Internal: 0,
                InternalHigh: 0,
                Offset: 0,
                OffsetHigh: 0,
                hEvent: self.event,
            };
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut bytes_read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Ok(bytes_read as usize);
            }
            let err = unsafe { win32::GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                return Ok(0);
            }
            if err != ERROR_IO_PENDING {
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            let wait_rc = unsafe { WaitForSingleObject(self.event, PIPE_IO_TIMEOUT_MS) };
            if wait_rc != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(self.handle, &ov);
                    let _ = WaitForSingleObject(self.event, 250);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "pipe read timed out",
                ));
            }
            let mut xfer: u32 = 0;
            let got = unsafe { GetOverlappedResult(self.handle, &ov, &mut xfer, 0) };
            if got == 0 {
                let gerr = unsafe { win32::GetLastError() };
                if gerr == ERROR_BROKEN_PIPE {
                    return Ok(0);
                }
                return Err(std::io::Error::from_raw_os_error(gerr as i32));
            }
            Ok(xfer as usize)
        }
    }

    impl Write for OverlappedPipeStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            unsafe { ResetEvent(self.event) };
            let mut ov = OVERLAPPED {
                Internal: 0,
                InternalHigh: 0,
                Offset: 0,
                OffsetHigh: 0,
                hEvent: self.event,
            };
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut written: u32 = 0;
            let ok =
                unsafe { WriteFile(self.handle, buf.as_ptr(), to_write, &mut written, &mut ov) };
            if ok != 0 {
                return Ok(written as usize);
            }
            let err = unsafe { win32::GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            let wait_rc = unsafe { WaitForSingleObject(self.event, PIPE_IO_TIMEOUT_MS) };
            if wait_rc != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(self.handle, &ov);
                    let _ = WaitForSingleObject(self.event, 250);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "pipe write timed out",
                ));
            }
            let mut xfer: u32 = 0;
            let got = unsafe { GetOverlappedResult(self.handle, &ov, &mut xfer, 0) };
            if got == 0 {
                let gerr = unsafe { win32::GetLastError() };
                return Err(std::io::Error::from_raw_os_error(gerr as i32));
            }
            Ok(xfer as usize)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            let _ = unsafe { FlushFileBuffers(self.handle) };
            Ok(())
        }
    }

    pub fn serve_connected_pipe_handle(
        pipe_handle: HANDLE,
        key: &[u8; 32],
        handler: &dyn GuardServiceHandler,
    ) -> Result<(), String> {
        let mut stream = match OverlappedPipeStream::new(pipe_handle) {
            Ok(s) => s,
            Err(e) => {
                unsafe {
                    let _ = DisconnectNamedPipe(pipe_handle);
                    CloseHandle(pipe_handle);
                }
                return Err(e);
            }
        };
        serve_authenticated_pipe_session(&mut stream, key, handler)
    }
}

/// Runs the hardened named-pipe listener loop on Windows until `stop_flag` is set.
///
/// Waits for `ConnectNamedPipe` completion on the active instance BEFORE spawning
/// a client handler thread or allocating the next pipe instance, preventing
/// `nMaxInstances` exhaustion while preserving bounded concurrency and clean shutdown.
#[cfg(windows)]
pub fn run_guard_pipe_server_loop(
    pipe_path: &str,
    sddl: &str,
    key: [u8; 32],
    handler: std::sync::Arc<dyn GuardServiceHandler>,
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut first = true;
    let active_workers = std::sync::Arc::new(AtomicUsize::new(0));
    while !stop_flag.load(Ordering::SeqCst) {
        while active_workers.load(Ordering::SeqCst) >= 14 && !stop_flag.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if stop_flag.load(Ordering::SeqCst) {
            break;
        }
        let handle = win_pipe::create_hardened_pipe_instance(pipe_path, sddl, first)?;
        first = false;
        match win_pipe::wait_for_pipe_connection(handle, &stop_flag) {
            Ok(true) => {
                let h_clone = std::sync::Arc::clone(&handler);
                let workers_clone = std::sync::Arc::clone(&active_workers);
                workers_clone.fetch_add(1, Ordering::SeqCst);
                let handle_usize = handle as usize;
                std::thread::spawn(move || {
                    struct WorkerGuard(std::sync::Arc<AtomicUsize>);
                    impl Drop for WorkerGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    let _guard = WorkerGuard(workers_clone);
                    let h = handle_usize as windows_sys::Win32::Foundation::HANDLE;
                    let _ = win_pipe::serve_connected_pipe_handle(h, &key, h_clone.as_ref());
                });
            }
            Ok(false) => {
                unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
                break;
            }
            Err(err) => {
                unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Checks via Win32 SCM whether `octopus-guard-svc` is currently registered.
#[must_use]
pub fn is_guard_service_installed() -> bool {
    #[cfg(windows)]
    {
        crate::service::default_service_manager()
            .service_status(GUARD_SERVICE_NAME)
            .map(|s| s.is_installed)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Sends an authenticated request to `pipe_path` using the HMAC key at `key_path`.
pub fn send_guard_pipe_request_at(
    pipe_path: &str,
    key_path: &Path,
    req: &GuardPipeRequest,
) -> Result<GuardPipeResponse, String> {
    #[cfg(windows)]
    {
        let key = load_guard_hmac_key_from(key_path)?;
        let mut stream = win_pipe::connect_pipe_sync(pipe_path)?;
        call_authenticated_pipe_session(&mut stream, &key, req)
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_path, key_path, req);
        Err("octopus-guard-svc named pipe is only supported on Windows".to_string())
    }
}

/// Sends an authenticated request to the default `\\.\pipe\AgentOctopusGuardSvc` endpoint.
pub fn send_guard_pipe_request(req: &GuardPipeRequest) -> Result<GuardPipeResponse, String> {
    send_guard_pipe_request_at(GUARD_PIPE_PATH, &guard_hmac_key_path(), req)
}

/// Probes `octopus-guard-svc` status, WFP live read-back count, ETW session status,
/// and AppContainer loopback readiness. Fails closed (`pipe_connected: false`) when absent.
#[must_use]
pub fn probe_guard_service_readback() -> GuardReadbackSnapshot {
    let service_installed = is_guard_service_installed();
    match send_guard_pipe_request(&GuardPipeRequest::GetWfpReadback) {
        Ok(resp) => GuardReadbackSnapshot {
            service_installed: true,
            pipe_connected: resp.ok,
            wfp_active_filter_count: resp.wfp_active_filter_count,
            etw_session_active: resp.etw_session_active,
            appcontainer_loopback_ready: resp.appcontainer_loopback_ready,
            detail: resp.detail,
        },
        Err(err) => GuardReadbackSnapshot {
            service_installed,
            pipe_connected: false,
            wfp_active_filter_count: 0,
            etw_session_active: false,
            appcontainer_loopback_ready: false,
            detail: if service_installed {
                format!("octopus-guard-svc installed but pipe unavailable: {err}")
            } else {
                "octopus-guard-svc not installed (run `octopus service install-guard` for elevated SYSTEM ETW/WFP/AppContainer loopback support)".to_string()
            },
        },
    }
}

/// Returns `true` iff `octopus-guard-svc` responded cleanly to an authenticated pipe handshake.
#[must_use]
pub fn is_guard_service_connected() -> bool {
    probe_guard_service_readback().pipe_connected
}

/// Queries live `FwpmFilterEnum0` filter count from `octopus-guard-svc`, or `None` if disconnected.
#[must_use]
pub fn query_guard_wfp_filter_count() -> Option<usize> {
    let snap = probe_guard_service_readback();
    if snap.pipe_connected {
        Some(snap.wfp_active_filter_count)
    } else {
        None
    }
}

/// Requests `octopus-guard-svc` to register a `NetworkIsolationSetAppContainerConfig`
/// loopback exemption on behalf of a de-elevated `octopus run --sandbox strict` child.
pub fn request_appcontainer_loopback_exemption(
    package_moniker: &str,
    sid_str: &str,
) -> Result<bool, String> {
    if package_moniker.trim().is_empty() || !is_valid_win32_sid_str(sid_str) {
        return Err("invalid AppContainer moniker or SID".to_string());
    }
    let resp = send_guard_pipe_request(&GuardPipeRequest::SetAppContainerLoopback {
        package_moniker: package_moniker.trim().to_string(),
        sid_str: sid_str.trim().to_string(),
    })?;
    if resp.ok {
        Ok(resp.loopback_exemption_granted)
    } else {
        Err(resp.detail)
    }
}

/// Queries bounded real-time ETW events captured by `octopus-guard-svc`.
#[must_use]
pub fn query_guard_etw_events(max_events: usize) -> Vec<GuardEtwEvent> {
    let bounded = max_events.clamp(1, 512);
    match send_guard_pipe_request(&GuardPipeRequest::QueryEtwEvents {
        max_events: bounded,
    }) {
        Ok(resp) if resp.ok => resp.etw_events,
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    struct MockPipe {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        tx: std::sync::mpsc::Sender<Vec<u8>>,
        buf: Vec<u8>,
    }

    impl MockPipe {
        fn pair() -> (Self, Self) {
            let (tx1, rx1) = std::sync::mpsc::channel();
            let (tx2, rx2) = std::sync::mpsc::channel();
            (
                Self {
                    rx: rx1,
                    tx: tx2,
                    buf: Vec::new(),
                },
                Self {
                    rx: rx2,
                    tx: tx1,
                    buf: Vec::new(),
                },
            )
        }
    }

    impl Read for MockPipe {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            while self.buf.is_empty() {
                let chunk = self
                    .rx
                    .recv()
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
                self.buf.extend_from_slice(&chunk);
            }
            let n = out.len().min(self.buf.len());
            out[..n].copy_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
            Ok(n)
        }
    }

    impl Write for MockPipe {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.tx
                .send(data.to_vec())
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct DummyHandler(Arc<Mutex<usize>>);
    impl GuardServiceHandler for DummyHandler {
        fn handle_request(&self, req: GuardPipeRequest) -> GuardPipeResponse {
            *self.0.lock().unwrap() += 1;
            match req {
                GuardPipeRequest::GetWfpReadback => GuardPipeResponse {
                    ok: true,
                    wfp_active_filter_count: 14,
                    etw_session_active: true,
                    appcontainer_loopback_ready: true,
                    loopback_exemption_granted: false,
                    etw_events: Vec::new(),
                    detail: "live BFE readback ok".to_string(),
                },
                GuardPipeRequest::SetAppContainerLoopback { sid_str, .. } => GuardPipeResponse {
                    ok: is_valid_win32_sid_str(&sid_str),
                    wfp_active_filter_count: 14,
                    etw_session_active: true,
                    appcontainer_loopback_ready: true,
                    loopback_exemption_granted: true,
                    etw_events: Vec::new(),
                    detail: "loopback exemption set".to_string(),
                },
                _ => GuardPipeResponse {
                    ok: true,
                    wfp_active_filter_count: 14,
                    etw_session_active: true,
                    appcontainer_loopback_ready: true,
                    loopback_exemption_granted: false,
                    etw_events: vec![GuardEtwEvent {
                        pid: 4242,
                        kind: "process_start".to_string(),
                        detail: "python.exe".to_string(),
                        timestamp_unix: 1_760_000_000,
                    }],
                    detail: "ok".to_string(),
                },
            }
        }
    }

    #[test]
    fn guard_sddl_and_hmac_session_verify_and_reject_tamper() {
        let sddl = build_guard_pipe_sddl(Some("S-1-5-21-100-200-300-1001"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains("(A;;GRGW;;;S-1-5-21-100-200-300-1001)"));
        assert!(!build_guard_pipe_sddl(Some("S-1-5-bad;SY")).contains("bad"));

        let key = [0x42u8; 32];
        let count = Arc::new(Mutex::new(0usize));
        let handler = Arc::new(DummyHandler(Arc::clone(&count)));
        let (mut client_stream, mut server_stream) = MockPipe::pair();
        let h_srv = Arc::clone(&handler);
        let t = std::thread::spawn(move || {
            serve_authenticated_pipe_session(&mut server_stream, &key, h_srv.as_ref())
        });
        let resp = call_authenticated_pipe_session(
            &mut client_stream,
            &key,
            &GuardPipeRequest::GetWfpReadback,
        )
        .expect("authenticated pipe call succeeds");
        t.join().unwrap().expect("server session ok");
        assert!(resp.ok);
        assert_eq!(resp.wfp_active_filter_count, 14);
        assert!(resp.etw_session_active);
        assert_eq!(*count.lock().unwrap(), 1);

        // Wrong HMAC key must fail closed!
        let bad_key = [0x99u8; 32];
        let (mut c2, mut s2) = MockPipe::pair();
        let h_srv2 = Arc::clone(&handler);
        let t2 = std::thread::spawn(move || {
            serve_authenticated_pipe_session(&mut s2, &key, h_srv2.as_ref())
        });
        let err_resp =
            call_authenticated_pipe_session(&mut c2, &bad_key, &GuardPipeRequest::GetWfpReadback);
        assert!(err_resp.is_err());
        assert!(t2.join().unwrap().is_err());
        assert_eq!(*count.lock().unwrap(), 1);
    }
}
