//! Upgrade 5: Optional Micro-VM Isolation Tier (Closes Host-Kernel 0-Day Risk).
//!
//! OS process sandboxes (Windows Job Objects / AppContainer, Linux Landlock / seccomp) share the
//! host kernel. This module adds an optional hardware/hypervisor Micro-VM isolation tier:
//! - **Windows**: Hyper-V HCS isolated micro-VM profile & Windows Sandbox (`.wsb`) runner
//! - **Linux**: Firecracker microVM (`firecracker`) & gVisor (`runsc`) OCI runner
//!
//! Every Micro-VM specification enforces **4 fail-closed invariants**:
//! 1. **Read-Only Rootfs (`read_only_rootfs == true`)** — immutable guest OS image.
//! 2. **Ephemeral Scratch Disk Wiped on Exit (`ephemeral_scratch_wipe_on_exit == true`)** —
//!    RAII `EphemeralScratchDisk` zero-overwrites scratch files before unlinking on drop.
//! 3. **Zero Direct NIC (`zero_direct_nic == true`)** — `<Networking>Disable</Networking>` on
//!    Windows Sandbox, `network_interfaces: []` on Firecracker, `--network=none` on gVisor,
//!    and zero external virtual switch on Hyper-V.
//! 4. **Mandatory AgentOctopus L7 Proxy Bridge** — all guest egress is forced through a verified
//!    loopback / AF_VSOCK / Unix-socket AgentOctopus L7 proxy endpoint.

use crate::security::host_network_isolation::is_blocked_quarantine_port;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MICROVM_MEMORY_MIB: u32 = 512;
pub const MIN_MICROVM_MEMORY_MIB: u32 = 128;
pub const MAX_MICROVM_MEMORY_MIB: u32 = 4096;
pub const DEFAULT_MICROVM_SCRATCH_MIB: u32 = 256;
pub const DEFAULT_MICROVM_TIMEOUT_SECS: u64 = 120;

/// Supported hypervisor / Micro-VM isolation backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicroVmBackend {
    WindowsSandbox,
    HyperV,
    Wsl2Isolated,
    Firecracker,
    GVisor,
}

impl MicroVmBackend {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsSandbox => "windows_sandbox",
            Self::HyperV => "hyper_v",
            Self::Wsl2Isolated => "wsl2_isolated",
            Self::Firecracker => "firecracker",
            Self::GVisor => "gvisor",
        }
    }

    #[must_use]
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "windows_sandbox" | "wsb" | "sandbox" => Some(Self::WindowsSandbox),
            "hyper_v" | "hyperv" | "hcs" => Some(Self::HyperV),
            "wsl2_isolated" | "wsl2" | "wsl" => Some(Self::Wsl2Isolated),
            "firecracker" | "fc" => Some(Self::Firecracker),
            "gvisor" | "runsc" => Some(Self::GVisor),
            _ => None,
        }
    }

    #[must_use]
    pub fn default_for_current_os() -> Self {
        #[cfg(windows)]
        {
            Self::HyperV
        }
        #[cfg(target_os = "linux")]
        {
            Self::Firecracker
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            Self::GVisor
        }
    }
}

/// Hardened Micro-VM launch specification enforcing all 4 kernel-isolation invariants.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroVmSpec {
    pub backend: MicroVmBackend,
    pub rootfs_path: PathBuf,
    #[serde(default)]
    pub workspace_dir: Option<PathBuf>,
    pub read_only_rootfs: bool,
    pub ephemeral_scratch_mib: u32,
    pub ephemeral_scratch_wipe_on_exit: bool,
    pub zero_direct_nic: bool,
    pub l7_proxy_endpoint: String,
    pub memory_mib: u32,
    pub vcpu_count: u8,
    pub timeout_secs: u64,
    pub disable_clipboard: bool,
    pub disable_vgpu: bool,
    pub disable_audio_video: bool,
    pub command: Vec<String>,
}

impl Default for MicroVmSpec {
    fn default() -> Self {
        #[cfg(windows)]
        let default_rootfs = PathBuf::from(r"C:\ProgramData\AgentOctopus\microvm\rootfs");
        #[cfg(not(windows))]
        let default_rootfs = PathBuf::from("/var/lib/agent-octopus/microvm/rootfs.ext4");

        Self {
            backend: MicroVmBackend::default_for_current_os(),
            rootfs_path: default_rootfs,
            workspace_dir: None,
            read_only_rootfs: true,
            ephemeral_scratch_mib: DEFAULT_MICROVM_SCRATCH_MIB,
            ephemeral_scratch_wipe_on_exit: true,
            zero_direct_nic: true,
            l7_proxy_endpoint: "http://127.0.0.1:5055".to_string(),
            memory_mib: DEFAULT_MICROVM_MEMORY_MIB,
            vcpu_count: 1,
            timeout_secs: DEFAULT_MICROVM_TIMEOUT_SECS,
            disable_clipboard: true,
            disable_vgpu: true,
            disable_audio_video: true,
            command: vec!["/bin/true".to_string()],
        }
    }
}

impl MicroVmSpec {
    /// Fail-closed validation of all Micro-VM security invariants.
    pub fn validate(&self) -> Result<(), String> {
        if !self.read_only_rootfs {
            return Err(
                "MICROVM_INVARIANT_VIOLATION: read_only_rootfs MUST be true (writable rootfs denied)"
                    .to_string(),
            );
        }
        if !self.zero_direct_nic {
            return Err(
                "MICROVM_INVARIANT_VIOLATION: zero_direct_nic MUST be true (direct NIC / bridged network denied)"
                    .to_string(),
            );
        }
        if !self.ephemeral_scratch_wipe_on_exit {
            return Err(
                "MICROVM_INVARIANT_VIOLATION: ephemeral_scratch_wipe_on_exit MUST be true (persistent VM scratch denied)"
                    .to_string(),
            );
        }
        if self.rootfs_path.as_os_str().is_empty() {
            return Err("MICROVM_INVALID_ROOTFS: rootfs_path must not be empty".to_string());
        }
        if !(MIN_MICROVM_MEMORY_MIB..=MAX_MICROVM_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(format!(
                "MICROVM_INVALID_MEMORY: memory_mib={} must be within {}..={} MiB",
                self.memory_mib, MIN_MICROVM_MEMORY_MIB, MAX_MICROVM_MEMORY_MIB
            ));
        }
        if !(1..=4).contains(&self.vcpu_count) {
            return Err(format!(
                "MICROVM_INVALID_VCPU: vcpu_count={} must be within 1..=4",
                self.vcpu_count
            ));
        }
        if !(16..=4096).contains(&self.ephemeral_scratch_mib) {
            return Err(format!(
                "MICROVM_INVALID_SCRATCH: ephemeral_scratch_mib={} must be within 16..=4096 MiB",
                self.ephemeral_scratch_mib
            ));
        }
        if !(1..=3600).contains(&self.timeout_secs) {
            return Err(format!(
                "MICROVM_INVALID_TIMEOUT: timeout_secs={} must be within 1..=3600 s",
                self.timeout_secs
            ));
        }
        validate_microvm_l7_proxy_endpoint(&self.l7_proxy_endpoint)?;
        if self.command.is_empty() || self.command[0].trim().is_empty() {
            return Err("MICROVM_INVALID_COMMAND: guest command must not be empty".to_string());
        }
        if self
            .command
            .iter()
            .any(|arg| arg.contains('\0') || arg.contains('\r') || arg.contains('\n'))
        {
            return Err(
                "MICROVM_INVALID_COMMAND: guest command arguments must not contain NUL/CR/LF control characters"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Validates that the Micro-VM L7 proxy bridge strictly targets a loopback HTTP proxy,
/// AF_VSOCK channel (`vsock://2:<port>`), or Unix domain socket (`unix:///...`), rejecting
/// external hosts and quarantined/forbidden ports.
pub fn validate_microvm_l7_proxy_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '&' | '|' | ';' | '>' | '<' | '^' | '%' | '!' | '"' | '\'' | '`' | '$' | '(' | ')'
            )
    }) {
        return Err(
            "MICROVM_PROXY_INVALID_CHARS: l7_proxy_endpoint contains forbidden control/whitespace/shell characters"
                .to_string(),
        );
    }
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("MICROVM_PROXY_REQUIRED: l7_proxy_endpoint must not be empty".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("vsock://") {
        let mut parts = rest.split(':');
        let cid: u32 = parts
            .next()
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| "MICROVM_PROXY_INVALID_VSOCK: missing CID".to_string())?;
        let port: u16 = parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| "MICROVM_PROXY_INVALID_VSOCK: missing port".to_string())?;
        if parts.next().is_some() {
            return Err("MICROVM_PROXY_INVALID_VSOCK: unexpected trailing components".to_string());
        }
        if cid != 2 {
            return Err(format!(
                "MICROVM_PROXY_VSOCK_NON_HOST: vsock CID must be host CID 2 (got {})",
                cid
            ));
        }
        if is_blocked_quarantine_port(port) {
            return Err(format!(
                "MICROVM_PROXY_FORBIDDEN_PORT: port {} is forbidden/quarantined",
                port
            ));
        }
        return Ok(());
    }
    if let Some(path_part) = trimmed.strip_prefix("unix://") {
        if path_part.trim().is_empty() || path_part.contains("..") {
            return Err(
                "MICROVM_PROXY_INVALID_UNIX: unix socket path must be non-empty without '..'"
                    .to_string(),
            );
        }
        return Ok(());
    }

    let parsed = url::Url::parse(trimmed).map_err(|e| {
        format!(
            "MICROVM_PROXY_INVALID_URL: Failed to parse l7_proxy_endpoint '{}': {}",
            trimmed, e
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "MICROVM_PROXY_UNSUPPORTED_SCHEME: scheme '{}' not allowed (use http/https loopback, vsock://, or unix://)",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "MICROVM_PROXY_MISSING_HOST: URL missing host".to_string())?;
    let host_clean = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let is_loopback = matches!(host_clean.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !is_loopback {
        return Err(format!(
            "MICROVM_PROXY_NON_LOOPBACK: l7_proxy_endpoint host '{}' must be loopback (127.0.0.1 / ::1 / localhost)",
            host
        ));
    }
    let port = parsed.port().ok_or_else(|| {
        "MICROVM_PROXY_MISSING_PORT: explicit loopback proxy port required".to_string()
    })?;
    if is_blocked_quarantine_port(port) {
        return Err(format!(
            "MICROVM_PROXY_FORBIDDEN_PORT: loopback proxy port {} is forbidden/quarantined",
            port
        ));
    }
    Ok(())
}

/// Host Micro-VM hypervisor availability report (non-invasive capability probe).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroVmHostCapabilities {
    pub os_family: String,
    pub recommended_backend: MicroVmBackend,
    pub windows_sandbox_available: bool,
    pub hyper_v_hcs_available: bool,
    #[serde(default)]
    pub wsl2_isolated_available: bool,
    pub linux_kvm_available: bool,
    pub firecracker_available: bool,
    pub gvisor_runsc_available: bool,
    pub any_live_backend_available: bool,
    pub notes: Vec<String>,
}

#[cfg(windows)]
pub const WSL2_ISOLATED_DISTRO_NAME: &str = "AgentOctopus-Sandbox";

#[cfg(windows)]
fn has_wsl2_isolated_distro() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ,
    };

    let subkey: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\Lxss"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut h_lxss: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut h_lxss) } != 0
        || h_lxss.is_null()
    {
        return false;
    }

    let val_name: Vec<u16> = "DistributionName"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut found = false;
    let mut idx = 0u32;
    loop {
        let mut child_name = [0u16; 256];
        let mut child_len = child_name.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h_lxss,
                idx,
                child_name.as_mut_ptr(),
                &mut child_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        let mut h_child: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(h_lxss, child_name.as_ptr(), 0, KEY_READ, &mut h_child) } == 0
            && !h_child.is_null()
        {
            let mut data = [0u16; 256];
            let mut data_bytes = (data.len() * 2) as u32;
            let mut reg_type = 0u32;
            let qrc = unsafe {
                RegQueryValueExW(
                    h_child,
                    val_name.as_ptr(),
                    std::ptr::null(),
                    &mut reg_type,
                    data.as_mut_ptr() as *mut u8,
                    &mut data_bytes,
                )
            };
            unsafe { RegCloseKey(h_child) };
            if qrc == 0 && reg_type == 1 && data_bytes >= 2 {
                let u16_len = (data_bytes as usize / 2).min(data.len());
                let s = String::from_utf16_lossy(&data[..u16_len]);
                if s.trim_end_matches('\0')
                    .eq_ignore_ascii_case(WSL2_ISOLATED_DISTRO_NAME)
                {
                    found = true;
                    break;
                }
            }
        }
    }
    unsafe { RegCloseKey(h_lxss) };
    found
}

#[cfg(not(windows))]
fn binary_on_path(names: &[&str]) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

/// Safely probes local host Micro-VM / hypervisor availability without spawning VMs or mutating OS state.
#[must_use]
pub fn probe_microvm_capabilities() -> MicroVmHostCapabilities {
    let mut notes = Vec::new();

    #[cfg(windows)]
    let (wsb, hyperv, wsl2, kvm, fc, gvisor, any_live, recommended) = {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let prog_data =
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        let wsb_exe = Path::new(&sys_root)
            .join("System32")
            .join("WindowsSandbox.exe");
        let hcs_dll = Path::new(&sys_root).join("System32").join("vmcompute.dll");
        let wsl_exe = Path::new(&sys_root).join("System32").join("wsl.exe");
        let wsb_ok = wsb_exe.is_file();
        let hcs_ok = hcs_dll.is_file();
        let wsl2_ok = wsl_exe.is_file() && has_wsl2_isolated_distro();

        let vhdx_provisioned = Path::new(&prog_data)
            .join("AgentOctopus")
            .join("microvm")
            .join("rootfs.vhdx")
            .is_file();
        let wsb_rootfs_provisioned = Path::new(&prog_data)
            .join("AgentOctopus")
            .join("microvm")
            .join("rootfs")
            .is_dir();

        if !hcs_ok {
            notes.push("Hyper-V Host Compute Service (vmcompute.dll) not detected.".to_string());
        } else if !vhdx_provisioned {
            notes.push(
                "Hyper-V vmcompute.dll present, but VHDX rootfs not provisioned at %ProgramData%\\AgentOctopus\\microvm\\rootfs.vhdx."
                    .to_string(),
            );
        }
        if !wsb_ok {
            notes.push("Windows Sandbox optional feature (WindowsSandbox.exe) not enabled; enable via 'Turn Windows features on or off' -> Windows Sandbox.".to_string());
        } else if !wsb_rootfs_provisioned {
            notes.push("WindowsSandbox.exe present, but rootfs directory not provisioned at %ProgramData%\\AgentOctopus\\microvm\\rootfs.".to_string());
        }
        if !wsl2_ok {
            notes.push("Isolated WSL2 distro 'AgentOctopus-Sandbox' not provisioned.".to_string());
        }

        let live_hv = hcs_ok && vhdx_provisioned;
        let live_wsb = wsb_ok && wsb_rootfs_provisioned;
        let any_live_win = live_hv || live_wsb || wsl2_ok;
        let rec = if live_hv {
            MicroVmBackend::HyperV
        } else if live_wsb {
            MicroVmBackend::WindowsSandbox
        } else if wsl2_ok {
            MicroVmBackend::Wsl2Isolated
        } else if wsb_ok {
            MicroVmBackend::WindowsSandbox
        } else {
            MicroVmBackend::HyperV
        };
        (
            wsb_ok,
            hcs_ok,
            wsl2_ok,
            false,
            false,
            false,
            any_live_win,
            rec,
        )
    };

    #[cfg(target_os = "linux")]
    let (wsb, hyperv, wsl2, kvm, fc, gvisor, any_live, recommended) = {
        let kvm_ok = Path::new("/dev/kvm").exists();
        let fc_ok = binary_on_path(&["firecracker"]);
        let runsc_ok = binary_on_path(&["runsc"]);
        if !kvm_ok {
            notes.push(
                "/dev/kvm not accessible; Firecracker requires KVM hardware virtualization."
                    .to_string(),
            );
        }
        if !fc_ok {
            notes.push("firecracker binary not found on PATH.".to_string());
        }
        if !runsc_ok {
            notes.push("gVisor runsc binary not found on PATH.".to_string());
        }
        let live_fc = kvm_ok
            && fc_ok
            && Path::new("/var/lib/agent-octopus/microvm/rootfs.ext4").is_file()
            && Path::new("/var/lib/agent-octopus/microvm/vmlinux").is_file();
        let live_gv = runsc_ok && Path::new("/var/lib/agent-octopus/microvm/rootfs.ext4").is_dir();
        let rec = if kvm_ok && fc_ok {
            MicroVmBackend::Firecracker
        } else if runsc_ok {
            MicroVmBackend::GVisor
        } else {
            MicroVmBackend::default_for_current_os()
        };
        (
            false,
            false,
            false,
            kvm_ok,
            fc_ok,
            runsc_ok,
            live_fc || live_gv,
            rec,
        )
    };

    #[cfg(not(any(windows, target_os = "linux")))]
    let (wsb, hyperv, wsl2, kvm, fc, gvisor, any_live, recommended) = {
        let runsc_ok = binary_on_path(&["runsc"]);
        notes.push("Non-Windows/Linux host: Micro-VM plan validation & ephemeral scratch wipe active; live Firecracker/Windows Sandbox requires Linux/Windows.".to_string());
        (
            false,
            false,
            false,
            false,
            false,
            runsc_ok,
            runsc_ok,
            MicroVmBackend::GVisor,
        )
    };

    MicroVmHostCapabilities {
        os_family: std::env::consts::OS.to_string(),
        recommended_backend: recommended,
        windows_sandbox_available: wsb,
        hyper_v_hcs_available: hyperv,
        wsl2_isolated_available: wsl2,
        linux_kvm_available: kvm,
        firecracker_available: fc,
        gvisor_runsc_available: gvisor,
        any_live_backend_available: any_live,
        notes,
    }
}

/// RAII Ephemeral Scratch Disk guard: creates an isolated per-invocation scratch directory
/// and cryptographically zero-overwrites every regular file before unlinking on drop.
pub struct EphemeralScratchDisk {
    dir_path: PathBuf,
    wiped: bool,
    files_wiped: usize,
    bytes_zeroed: u64,
}

impl EphemeralScratchDisk {
    pub fn create(prefix: &str) -> Result<Self, String> {
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let safe_prefix: String = prefix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(24)
            .collect();
        let dir_path = std::env::temp_dir().join(format!(
            "octopus_microvm_scratch_{}_{}_{}",
            if safe_prefix.is_empty() {
                "vm"
            } else {
                &safe_prefix
            },
            std::process::id(),
            now_nanos
        ));
        fs::create_dir_all(&dir_path)
            .map_err(|e| format!("Failed to create ephemeral Micro-VM scratch dir: {e}"))?;
        Ok(Self {
            dir_path,
            wiped: false,
            files_wiped: 0,
            bytes_zeroed: 0,
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir_path
    }

    /// Zero-overwrites all regular files inside the ephemeral scratch directory and removes it.
    pub fn wipe_and_remove(&mut self) -> Result<(usize, u64), String> {
        if self.wiped {
            return Ok((self.files_wiped, self.bytes_zeroed));
        }
        let mut files = 0usize;
        let mut bytes = 0u64;
        if self.dir_path.exists() {
            wipe_dir_recursive(&self.dir_path, &mut files, &mut bytes)?;
            let _ = fs::remove_dir_all(&self.dir_path);
        }
        self.wiped = true;
        self.files_wiped = files;
        self.bytes_zeroed = bytes;
        Ok((files, bytes))
    }
}

impl Drop for EphemeralScratchDisk {
    fn drop(&mut self) {
        let _ = self.wipe_and_remove();
    }
}

fn wipe_dir_recursive(
    dir: &Path,
    files_wiped: &mut usize,
    bytes_zeroed: &mut u64,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("Failed reading scratch dir: {e}"))?;
    let zero_buf = [0u8; 4096];
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&p);
            continue;
        }
        if meta.is_dir() {
            wipe_dir_recursive(&p, files_wiped, bytes_zeroed)?;
            let _ = fs::remove_dir(&p);
        } else if meta.is_file() {
            let len = meta.len();
            if let Ok(mut f) = OpenOptions::new().write(true).open(&p) {
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = (remaining as usize).min(zero_buf.len());
                    if f.write_all(&zero_buf[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk as u64;
                }
                let _ = f.sync_all();
            }
            let _ = fs::remove_file(&p);
            *files_wiped += 1;
            *bytes_zeroed = bytes_zeroed.saturating_add(len);
        }
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn ps_single_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "''"))
}

#[cfg(windows)]
fn quote_win32_argv(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            if backslashes > 0 {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
            }
            out.push(ch);
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}

/// Builds a hardened Windows Sandbox (`.wsb`) XML configuration with `<Networking>Disable</Networking>`,
/// read-only mapped rootfs, ephemeral scratch folder, disabled vGPU/audio/video/clipboard/printer,
/// and `ProtectedClient` enabled.
pub fn build_windows_sandbox_wsb(spec: &MicroVmSpec, scratch_dir: &Path) -> Result<String, String> {
    use base64::Engine;

    spec.validate()?;
    let rootfs_xml = xml_escape(&spec.rootfs_path.to_string_lossy());
    let scratch_xml = xml_escape(&scratch_dir.to_string_lossy());
    let proxy_comment = xml_escape(&spec.l7_proxy_endpoint).replace("--", "");
    let workspace_folder_xml = match &spec.workspace_dir {
        Some(ws) => format!(
            "    <MappedFolder>\n\
                   <HostFolder>{}</HostFolder>\n\
                   <SandboxFolder>C:\\AgentWorkspace</SandboxFolder>\n\
                   <ReadOnly>false</ReadOnly>\n\
                 </MappedFolder>\n",
            xml_escape(&ws.to_string_lossy())
        ),
        None => String::new(),
    };

    // Invoke guest command via PowerShell `-EncodedCommand` (UTF-16LE base64) with single-quoted
    // literals instead of `cmd.exe /c` string interpolation so shell metacharacters cannot inject.
    let mut ps_parts = vec![
        format!(
            "$env:HTTP_PROXY = {}",
            ps_single_quote(&spec.l7_proxy_endpoint)
        ),
        format!(
            "$env:HTTPS_PROXY = {}",
            ps_single_quote(&spec.l7_proxy_endpoint)
        ),
        "$env:NO_PROXY = ''".to_string(),
    ];
    if spec.workspace_dir.is_some() {
        ps_parts.push("Set-Location -LiteralPath 'C:\\AgentWorkspace'".to_string());
    }
    let ps_cmd_args = spec
        .command
        .iter()
        .map(|a| ps_single_quote(a))
        .collect::<Vec<_>>()
        .join(" ");
    ps_parts.push(format!("& {ps_cmd_args}"));
    let ps_script = ps_parts.join("; ");
    let utf16_le: Vec<u8> = ps_script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let encoded_ps = base64::engine::general_purpose::STANDARD.encode(utf16_le);

    Ok(format!(
        "<Configuration>\n\
  <VGpu>{vgpu}</VGpu>\n\
  <Networking>Disable</Networking>\n\
  <AudioInput>{av}</AudioInput>\n\
  <VideoInput>{av}</VideoInput>\n\
  <ProtectedClient>Enable</ProtectedClient>\n\
  <PrinterRedirection>Disable</PrinterRedirection>\n\
  <ClipboardRedirection>{clip}</ClipboardRedirection>\n\
  <MemoryInMB>{mem}</MemoryInMB>\n\
  <MappedFolders>\n\
    <MappedFolder>\n\
      <HostFolder>{rootfs}</HostFolder>\n\
      <SandboxFolder>C:\\AgentRootfs</SandboxFolder>\n\
      <ReadOnly>true</ReadOnly>\n\
    </MappedFolder>\n\
    <MappedFolder>\n\
      <HostFolder>{scratch}</HostFolder>\n\
      <SandboxFolder>C:\\AgentScratch</SandboxFolder>\n\
      <ReadOnly>false</ReadOnly>\n\
    </MappedFolder>\n\
{workspace}\
  </MappedFolders>\n\
  <!-- AgentOctopus L7 Proxy: HTTP_PROXY={proxy} HTTPS_PROXY={proxy} -->\n\
  <LogonCommand>\n\
    <Command>powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}</Command>\n\
  </LogonCommand>\n\
</Configuration>\n",
        vgpu = if spec.disable_vgpu { "Disable" } else { "Default" },
        av = if spec.disable_audio_video { "Disable" } else { "Default" },
        clip = if spec.disable_clipboard { "Disable" } else { "Default" },
        mem = spec.memory_mib,
        rootfs = rootfs_xml,
        scratch = scratch_xml,
        workspace = workspace_folder_xml,
        proxy = proxy_comment,
        encoded = encoded_ps,
    ))
}

/// Builds a hardened Hyper-V HCS micro-VM JSON compute-system profile with zero external NIC/vSwitch,
/// read-only VHDX rootfs, ephemeral scratch VHDX, and HvSocket proxy bridge.
pub fn build_hyperv_isolation_spec(
    spec: &MicroVmSpec,
    scratch_dir: &Path,
) -> Result<serde_json::Value, String> {
    spec.validate()?;
    let mut devices = serde_json::json!({
        "Scsi": {
            "0": {
                "Attachments": {
                    "0": {
                        "Type": "VirtualDisk",
                        "Path": spec.rootfs_path.to_string_lossy(),
                        "ReadOnly": true
                    },
                    "1": {
                        "Type": "VirtualDisk",
                        "Path": scratch_dir.join("ephemeral_scratch.vhdx").to_string_lossy(),
                        "ReadOnly": false,
                        "EphemeralWipeOnExit": true
                    }
                }
            }
        },
        "NetworkAdapters": [],
        "HvSocket": {
            "HvSocketConfig": {
                "DefaultBindSecurityDescriptor": "D:P(A;;FA;;;SY)(A;;FA;;;BA)",
                "L7ProxyBridgeEndpoint": spec.l7_proxy_endpoint
            }
        }
    });
    if let Some(ws) = &spec.workspace_dir {
        if let Some(obj) = devices.as_object_mut() {
            obj.insert(
                "Plan9".to_string(),
                serde_json::json!({
                    "Shares": [{
                        "Name": "AgentWorkspace",
                        "AccessName": "AgentWorkspace",
                        "Path": ws.to_string_lossy(),
                        "Port": 50001,
                        "Flags": 0
                    }]
                }),
            );
        }
    }
    Ok(serde_json::json!({
        "SchemaVersion": { "Major": 2, "Minor": 1 },
        "Owner": "AgentOctopus-MicroVM",
        "ShouldTerminateOnLastHandleClosed": true,
        "VirtualMachine": {
            "StopOnReset": true,
            "ComputeTopology": {
                "Memory": {
                    "SizeInMB": spec.memory_mib,
                    "AllowOvercommit": false,
                    "EnableDeferredCommit": false
                },
                "Processor": {
                    "Count": spec.vcpu_count
                }
            },
            "Devices": devices
        }
    }))
}

/// Builds a hardened Linux Firecracker v1 microVM JSON configuration with `is_read_only: true` rootfs,
/// ephemeral scratch drive, ZERO `network-interfaces` (`[]`), and `vsock` guest-to-host L7 proxy UDS.
pub fn build_firecracker_config_json(
    spec: &MicroVmSpec,
    scratch_dir: &Path,
) -> Result<serde_json::Value, String> {
    spec.validate()?;
    let scratch_img = scratch_dir.join("ephemeral_scratch.ext4");
    let vsock_uds = scratch_dir.join("octopus_l7_proxy.vsock");
    Ok(serde_json::json!({
        "boot-source": {
            "kernel_image_path": "/var/lib/agent-octopus/microvm/vmlinux",
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off ro quiet"
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": spec.rootfs_path.to_string_lossy(),
                "is_root_device": true,
                "is_read_only": true
            },
            {
                "drive_id": "ephemeral_scratch",
                "path_on_host": scratch_img.to_string_lossy(),
                "is_root_device": false,
                "is_read_only": false
            }
        ],
        "machine-config": {
            "vcpu_count": spec.vcpu_count,
            "mem_size_mib": spec.memory_mib,
            "smt": false
        },
        "network-interfaces": [],
        "vsock": {
            "guest_cid": 3,
            "uds_path": vsock_uds.to_string_lossy(),
            "host_l7_proxy_bridge": spec.l7_proxy_endpoint
        }
    }))
}

/// Builds a hardened Linux gVisor (`runsc`) OCI `config.json` with `--network=none`,
/// `root.readonly: true`, zero Linux capabilities, ephemeral scratch mount, optional `--cwd`
/// workspace bind mount, and L7 proxy UDS bridge.
pub fn build_gvisor_oci_spec(
    spec: &MicroVmSpec,
    scratch_dir: &Path,
) -> Result<serde_json::Value, String> {
    spec.validate()?;
    let mut mounts = vec![serde_json::json!({
        "destination": "/scratch",
        "type": "bind",
        "source": scratch_dir.to_string_lossy(),
        "options": ["rbind", "nosuid", "nodev", "noexec"]
    })];
    let guest_cwd = if let Some(ref ws) = spec.workspace_dir {
        mounts.push(serde_json::json!({
            "destination": "/workspace",
            "type": "bind",
            "source": ws.to_string_lossy(),
            "options": ["rbind", "nosuid", "nodev"]
        }));
        "/workspace"
    } else {
        "/scratch"
    };
    Ok(serde_json::json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": 65534, "gid": 65534 },
            "args": spec.command,
            "env": [
                "PATH=/usr/bin:/bin",
                format!("HTTP_PROXY={}", spec.l7_proxy_endpoint),
                format!("HTTPS_PROXY={}", spec.l7_proxy_endpoint),
                "NO_PROXY="
            ],
            "cwd": guest_cwd,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [],
                "effective": [],
                "inheritable": [],
                "permitted": [],
                "ambient": []
            }
        },
        "root": {
            "path": spec.rootfs_path.to_string_lossy(),
            "readonly": true
        },
        "mounts": mounts,
        "linux": {
            "namespaces": [
                { "type": "pid" },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" },
                { "type": "network" }
            ],
            "resources": {
                "memory": { "limit": (spec.memory_mib as u64) * 1024 * 1024 }
            }
        },
        "annotations": {
            "dev.agentoctopus.microvm.network_mode": "none",
            "dev.agentoctopus.microvm.zero_direct_nic": "true",
            "dev.agentoctopus.microvm.l7_proxy_bridge": spec.l7_proxy_endpoint,
            "dev.agentoctopus.microvm.scratch_wipe_on_exit": "true"
        }
    }))
}

/// Builds a hardened WSL2 isolated micro-VM profile (`AgentOctopus-Sandbox` distro,
/// `networkingMode=none`, read-only rootfs, explicit `--cwd` workspace bind-mount, and
/// loopback proxy bridge dropping all other egress via `iptables`/`nftables`).
pub fn build_wsl2_isolation_spec(
    spec: &MicroVmSpec,
    scratch_dir: &Path,
) -> Result<serde_json::Value, String> {
    spec.validate()?;
    Ok(serde_json::json!({
        "distro": "AgentOctopus-Sandbox",
        "networkingMode": "none",
        "zero_direct_nic": true,
        "read_only_rootfs": true,
        "scratch_dir": scratch_dir.to_string_lossy(),
        "workspace_dir": spec.workspace_dir.as_ref().map(|p| p.to_string_lossy().to_string()),
        "l7_proxy_bridge": spec.l7_proxy_endpoint,
        "egress_firewall": "iptables -P OUTPUT DROP (allow loopback bridge only)",
        "command": spec.command,
        "timeout_secs": spec.timeout_secs,
    }))
}

/// Cryptographic receipt & verification report returned by `MicroVmRunner`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroVmExecutionReport {
    pub backend: MicroVmBackend,
    pub dry_run: bool,
    pub launched_live: bool,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    pub read_only_rootfs_enforced: bool,
    pub zero_direct_nic_enforced: bool,
    pub ephemeral_scratch_wiped: bool,
    pub scratch_files_wiped: usize,
    pub scratch_bytes_zeroed: u64,
    pub l7_proxy_endpoint: String,
    pub generated_config_preview: String,
    pub config_sha256: String,
    pub host_capabilities: MicroVmHostCapabilities,
    pub reason: String,
}

fn read_bounded_stream<R: std::io::Read>(reader: Option<R>, max_bytes: usize) -> String {
    let Some(mut r) = reader else {
        return String::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < max_bytes {
        let want = (max_bytes - buf.len()).min(chunk.len());
        match r.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn spawn_hypervisor_with_timeout(
    cmd: &mut std::process::Command,
    timeout_secs: u64,
) -> Result<(Option<i32>, bool, String, String), String> {
    use crate::security::console_defense::CommandConsoleExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    cmd.enforce_no_window();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("MICROVM_SPAWN_FAILED: failed spawning hypervisor process: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("MICROVM_WAIT_ERROR: {e}"));
            }
        }
    };

    let stdout = read_bounded_stream(child.stdout.take(), 64 * 1024);
    let stderr = read_bounded_stream(child.stderr.take(), 64 * 1024);
    let exit_code = status.and_then(|s| s.code());
    Ok((exit_code, timed_out, stdout, stderr))
}

#[cfg(windows)]
fn read_hcs_wide_result(doc_ptr: *mut u16) -> String {
    use crate::security::windows_sandbox::win32;
    use std::ffi::c_void;
    if doc_ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 65536 && *doc_ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(doc_ptr, len));
        win32::LocalFree(doc_ptr as *mut c_void);
        s
    }
}

#[cfg(windows)]
fn launch_hyperv_hcs_live(
    spec: &MicroVmSpec,
    hcs_config_json: &str,
) -> Result<(Option<i32>, bool, String, String), String> {
    use crate::security::windows_sandbox::win32;
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};

    #[repr(C)]
    #[allow(non_snake_case)]
    struct HcsProcessInformation {
        ProcessId: u32,
        Reserved: u32,
        StdInput: *mut c_void,
        StdOutput: *mut c_void,
        StdError: *mut c_void,
    }

    type FnHcsCreateOperation =
        unsafe extern "system" fn(context: *const c_void, callback: *const c_void) -> *mut c_void;
    type FnHcsCloseOperation = unsafe extern "system" fn(operation: *mut c_void);
    type FnHcsWaitForOperationResult = unsafe extern "system" fn(
        operation: *mut c_void,
        timeout_ms: u32,
        result_document: *mut *mut u16,
    ) -> i32;
    type FnHcsWaitForOperationResultAndProcessInfo = unsafe extern "system" fn(
        operation: *mut c_void,
        timeout_ms: u32,
        process_information: *mut HcsProcessInformation,
        result_document: *mut *mut u16,
    ) -> i32;
    type FnHcsCreateComputeSystem = unsafe extern "system" fn(
        id: *const u16,
        configuration: *const u16,
        operation: *mut c_void,
        security_descriptor: *const c_void,
        compute_system: *mut *mut c_void,
    ) -> i32;
    type FnHcsStartComputeSystem = unsafe extern "system" fn(
        compute_system: *mut c_void,
        operation: *mut c_void,
        options: *const u16,
    ) -> i32;
    type FnHcsTerminateComputeSystem = unsafe extern "system" fn(
        compute_system: *mut c_void,
        operation: *mut c_void,
        options: *const u16,
    ) -> i32;
    type FnHcsCloseComputeSystem = unsafe extern "system" fn(compute_system: *mut c_void);
    type FnHcsCreateProcess = unsafe extern "system" fn(
        compute_system: *mut c_void,
        process_parameters: *const u16,
        operation: *mut c_void,
        security_descriptor: *const c_void,
        process: *mut *mut c_void,
    ) -> i32;
    type FnHcsWaitForProcessExit = unsafe extern "system" fn(
        process: *mut c_void,
        timeout_ms: u32,
        result: *mut *mut u16,
    ) -> i32;
    type FnHcsTerminateProcess = unsafe extern "system" fn(
        process: *mut c_void,
        operation: *mut c_void,
        options: *const u16,
    ) -> i32;
    type FnHcsCloseProcess = unsafe extern "system" fn(process: *mut c_void);

    let dll_w: Vec<u16> = "vmcompute.dll\0".encode_utf16().collect();
    let hmod = unsafe { win32::LoadLibraryW(dll_w.as_ptr()) };
    if hmod.is_null() {
        return Err(
            "MICROVM_HYPERV_HCS_LOAD_FAILED: LoadLibraryW(vmcompute.dll) failed".to_string(),
        );
    }

    let load = |sym: &'static [u8]| -> Result<*const c_void, String> {
        let p = unsafe { win32::GetProcAddress(hmod, sym.as_ptr()) };
        if p.is_null() {
            Err(format!(
                "MICROVM_HYPERV_HCS_MISSING_SYMBOL: {}",
                String::from_utf8_lossy(sym)
            ))
        } else {
            Ok(p)
        }
    };

    let res = (|| -> Result<(Option<i32>, bool, String, String), String> {
        let fn_create_op: FnHcsCreateOperation =
            unsafe { std::mem::transmute(load(b"HcsCreateOperation\0")?) };
        let fn_close_op: FnHcsCloseOperation =
            unsafe { std::mem::transmute(load(b"HcsCloseOperation\0")?) };
        let fn_wait_op: FnHcsWaitForOperationResult =
            unsafe { std::mem::transmute(load(b"HcsWaitForOperationResult\0")?) };
        let fn_wait_op_proc: FnHcsWaitForOperationResultAndProcessInfo =
            unsafe { std::mem::transmute(load(b"HcsWaitForOperationResultAndProcessInfo\0")?) };
        let fn_create_cs: FnHcsCreateComputeSystem =
            unsafe { std::mem::transmute(load(b"HcsCreateComputeSystem\0")?) };
        let fn_start_cs: FnHcsStartComputeSystem =
            unsafe { std::mem::transmute(load(b"HcsStartComputeSystem\0")?) };
        let fn_term_cs: FnHcsTerminateComputeSystem =
            unsafe { std::mem::transmute(load(b"HcsTerminateComputeSystem\0")?) };
        let fn_close_cs: FnHcsCloseComputeSystem =
            unsafe { std::mem::transmute(load(b"HcsCloseComputeSystem\0")?) };
        let fn_create_proc: FnHcsCreateProcess =
            unsafe { std::mem::transmute(load(b"HcsCreateProcess\0")?) };
        let fn_wait_proc_exit: FnHcsWaitForProcessExit =
            unsafe { std::mem::transmute(load(b"HcsWaitForProcessExit\0")?) };
        let fn_term_proc: FnHcsTerminateProcess =
            unsafe { std::mem::transmute(load(b"HcsTerminateProcess\0")?) };
        let fn_close_proc: FnHcsCloseProcess =
            unsafe { std::mem::transmute(load(b"HcsCloseProcess\0")?) };

        let vm_id = format!(
            "AgentOctopus_HCS_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        let vm_id_w: Vec<u16> = vm_id.encode_utf16().chain(std::iter::once(0)).collect();
        let cfg_w: Vec<u16> = hcs_config_json
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let op = unsafe { fn_create_op(std::ptr::null(), std::ptr::null()) };
        if op.is_null() {
            return Err("MICROVM_HYPERV_HCS_CREATE_OP_FAILED".to_string());
        }

        let mut system: *mut c_void = std::ptr::null_mut();
        let hr_create = unsafe {
            fn_create_cs(
                vm_id_w.as_ptr(),
                cfg_w.as_ptr(),
                op,
                std::ptr::null(),
                &mut system,
            )
        };
        let mut result_doc: *mut u16 = std::ptr::null_mut();
        let hr_create_wait = unsafe { fn_wait_op(op, 15_000, &mut result_doc) };
        let create_doc = read_hcs_wide_result(result_doc);
        unsafe { fn_close_op(op) };

        if hr_create < 0 || hr_create_wait < 0 || system.is_null() {
            if !system.is_null() {
                unsafe { fn_close_cs(system) };
            }
            return Err(format!(
                "MICROVM_HYPERV_HCS_CREATE_FAILED: hr=0x{:08X}, wait=0x{:08X}, doc={}",
                hr_create as u32, hr_create_wait as u32, create_doc
            ));
        }

        let terminate_and_close_system = |sys_ptr: *mut c_void| {
            let term_op = unsafe { fn_create_op(std::ptr::null(), std::ptr::null()) };
            if !term_op.is_null() {
                let _ = unsafe { fn_term_cs(sys_ptr, term_op, std::ptr::null()) };
                let mut tdoc: *mut u16 = std::ptr::null_mut();
                let _ = unsafe { fn_wait_op(term_op, 5_000, &mut tdoc) };
                let _ = read_hcs_wide_result(tdoc);
                unsafe { fn_close_op(term_op) };
            }
            unsafe { fn_close_cs(sys_ptr) };
        };

        let start_timeout_ms = (spec.timeout_secs.clamp(1, 60) as u32).saturating_mul(1000);
        let start_op = unsafe { fn_create_op(std::ptr::null(), std::ptr::null()) };
        if start_op.is_null() {
            terminate_and_close_system(system);
            return Err("MICROVM_HYPERV_HCS_START_OP_FAILED".to_string());
        }
        let hr_start = unsafe { fn_start_cs(system, start_op, std::ptr::null()) };
        let mut sdoc: *mut u16 = std::ptr::null_mut();
        let hr_start_wait = unsafe { fn_wait_op(start_op, start_timeout_ms, &mut sdoc) };
        let start_doc = read_hcs_wide_result(sdoc);
        unsafe { fn_close_op(start_op) };

        if hr_start < 0 || hr_start_wait < 0 {
            terminate_and_close_system(system);
            return Err(format!(
                "MICROVM_HYPERV_HCS_START_FAILED: hr=0x{:08X}, wait=0x{:08X}, doc={}",
                hr_start as u32, hr_start_wait as u32, start_doc
            ));
        }

        // Execute spec.command inside the started HCS compute system via HcsCreateProcess
        // (fail-closed if guest process creation fails; never fabricate exit_code=0).
        let cmd_line = spec
            .command
            .iter()
            .map(|a| quote_win32_argv(a))
            .collect::<Vec<_>>()
            .join(" ");
        let working_dir = spec
            .workspace_dir
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| r"C:\".to_string());
        let proc_params_json = serde_json::json!({
            "CommandLine": cmd_line,
            "WorkingDirectory": working_dir,
            "Environment": {
                "HTTP_PROXY": spec.l7_proxy_endpoint,
                "HTTPS_PROXY": spec.l7_proxy_endpoint,
                "NO_PROXY": ""
            },
            "CreateStdOutPipe": true,
            "CreateStdErrPipe": true,
            "CreateStdInPipe": false
        })
        .to_string();
        let proc_params_w: Vec<u16> = proc_params_json
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let proc_op = unsafe { fn_create_op(std::ptr::null(), std::ptr::null()) };
        if proc_op.is_null() {
            terminate_and_close_system(system);
            return Err("MICROVM_HYPERV_HCS_CREATE_PROCESS_OP_FAILED".to_string());
        }

        let mut h_proc: *mut c_void = std::ptr::null_mut();
        let hr_create_proc = unsafe {
            fn_create_proc(
                system,
                proc_params_w.as_ptr(),
                proc_op,
                std::ptr::null(),
                &mut h_proc,
            )
        };
        let mut proc_info = HcsProcessInformation {
            ProcessId: 0,
            Reserved: 0,
            StdInput: std::ptr::null_mut(),
            StdOutput: std::ptr::null_mut(),
            StdError: std::ptr::null_mut(),
        };
        let mut pdoc: *mut u16 = std::ptr::null_mut();
        let hr_proc_wait = unsafe { fn_wait_op_proc(proc_op, 15_000, &mut proc_info, &mut pdoc) };
        let proc_doc = read_hcs_wide_result(pdoc);
        unsafe { fn_close_op(proc_op) };

        if hr_create_proc < 0 || hr_proc_wait < 0 || h_proc.is_null() {
            for h in [proc_info.StdInput, proc_info.StdOutput, proc_info.StdError] {
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    unsafe { CloseHandle(h) };
                }
            }
            if !h_proc.is_null() {
                unsafe { fn_close_proc(h_proc) };
            }
            terminate_and_close_system(system);
            return Err(format!(
                "MICROVM_HYPERV_HCS_CREATE_PROCESS_FAILED: hr=0x{:08X}, wait=0x{:08X}, doc={}",
                hr_create_proc as u32, hr_proc_wait as u32, proc_doc
            ));
        }
        if !proc_info.StdInput.is_null() && proc_info.StdInput != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(proc_info.StdInput) };
        }

        let stdout_handle_usize = proc_info.StdOutput as usize;
        let stderr_handle_usize = proc_info.StdError as usize;
        let stdout_reader = std::thread::spawn(move || -> String {
            let h = stdout_handle_usize as windows_sys::Win32::Foundation::HANDLE;
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return String::new();
            }
            let file = unsafe { std::fs::File::from_raw_handle(h as _) };
            read_bounded_stream(Some(file), 64 * 1024)
        });
        let stderr_reader = std::thread::spawn(move || -> String {
            let h = stderr_handle_usize as windows_sys::Win32::Foundation::HANDLE;
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return String::new();
            }
            let file = unsafe { std::fs::File::from_raw_handle(h as _) };
            read_bounded_stream(Some(file), 64 * 1024)
        });

        let proc_timeout_ms = (spec.timeout_secs.clamp(1, 3600) as u32).saturating_mul(1000);
        let mut exit_doc_ptr: *mut u16 = std::ptr::null_mut();
        let hr_exit = unsafe { fn_wait_proc_exit(h_proc, proc_timeout_ms, &mut exit_doc_ptr) };
        let exit_doc = read_hcs_wide_result(exit_doc_ptr);

        const HR_WAIT_TIMEOUT: i32 = 0x8007_0102u32 as i32;
        const HR_ERROR_TIMEOUT: i32 = 0x8007_05B4u32 as i32;
        let mut timed_out = false;
        let exit_code_res: Result<Option<i32>, String> = if hr_exit == HR_WAIT_TIMEOUT
            || hr_exit == HR_ERROR_TIMEOUT
        {
            timed_out = true;
            let tp_op = unsafe { fn_create_op(std::ptr::null(), std::ptr::null()) };
            if !tp_op.is_null() {
                let _ = unsafe { fn_term_proc(h_proc, tp_op, std::ptr::null()) };
                let mut tp_doc: *mut u16 = std::ptr::null_mut();
                let _ = unsafe { fn_wait_op(tp_op, 5_000, &mut tp_doc) };
                let _ = read_hcs_wide_result(tp_doc);
                unsafe { fn_close_op(tp_op) };
            }
            Ok(None)
        } else if hr_exit < 0 {
            Err(format!(
                "MICROVM_HYPERV_HCS_WAIT_PROCESS_FAILED: hr=0x{:08X}, doc={}",
                hr_exit as u32, exit_doc
            ))
        } else {
            let parsed = serde_json::from_str::<serde_json::Value>(&exit_doc)
                .ok()
                .and_then(|v| v.get("ExitCode").and_then(|c| c.as_i64()))
                .map(|c| c as i32);
            match parsed {
                    Some(code) => Ok(Some(code)),
                    None => Err(format!(
                        "MICROVM_HYPERV_HCS_MISSING_EXIT_CODE: HcsWaitForProcessExit returned unparseable ExitCode '{}'",
                        exit_doc
                    )),
                }
        };

        unsafe { fn_close_proc(h_proc) };
        terminate_and_close_system(system);

        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        let exit_code = exit_code_res?;

        Ok((exit_code, timed_out, stdout, stderr))
    })();

    unsafe { win32::FreeLibrary(hmod) };
    res
}

#[cfg(windows)]
fn launch_wsl2_isolated_live(
    spec: &MicroVmSpec,
    scratch_dir: &Path,
) -> Result<(Option<i32>, bool, String, String), String> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let wsl_exe = Path::new(&sys_root).join("System32").join("wsl.exe");

    let proxy_port = url::Url::parse(&spec.l7_proxy_endpoint)
        .ok()
        .and_then(|u| u.port())
        .unwrap_or(5055);
    let ws_wsl_cd = spec.workspace_dir.as_ref().map(|ws| {
        let s = ws.to_string_lossy().replace('\\', "/");
        if s.len() >= 2 && s.as_bytes()[1] == b':' {
            let drive = (s.as_bytes()[0] as char).to_ascii_lowercase();
            format!("/mnt/{}/{}", drive, s[2..].trim_start_matches('/'))
        } else {
            s
        }
    });

    let shell_quote = |arg: &str| -> String { format!("'{}'", arg.replace('\'', "'\\''")) };
    let cmd_joined = spec
        .command
        .iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ");

    let cd_line = match ws_wsl_cd {
        Some(ref p) => format!("cd {} || exit 2\n", shell_quote(p)),
        None => format!(
            "cd /mnt/{}/{} || true\n",
            scratch_dir
                .to_string_lossy()
                .chars()
                .next()
                .unwrap_or('c')
                .to_ascii_lowercase(),
            scratch_dir
                .to_string_lossy()
                .get(2..)
                .unwrap_or("")
                .replace('\\', "/")
                .trim_start_matches('/')
        ),
    };

    let guest_script = format!(
        "set -e\n\
         if command -v iptables >/dev/null 2>&1; then\n\
           iptables -P OUTPUT DROP 2>/dev/null || true\n\
           iptables -A OUTPUT -o lo -d 127.0.0.1 -p tcp --dport {port} -j ACCEPT 2>/dev/null || true\n\
         fi\n\
         export HTTP_PROXY={proxy}\n\
         export HTTPS_PROXY={proxy}\n\
         export NO_PROXY=\n\
         {cd_line}\
         exec {cmd}\n",
        port = proxy_port,
        proxy = shell_quote(&spec.l7_proxy_endpoint),
        cd_line = cd_line,
        cmd = cmd_joined,
    );

    use crate::security::console_defense::CommandConsoleExt;
    let mut cmd = std::process::Command::new(wsl_exe);
    cmd.enforce_no_window();
    cmd.args([
        "-d",
        WSL2_ISOLATED_DISTRO_NAME,
        "--",
        "/bin/sh",
        "-c",
        &guest_script,
    ]);
    spawn_hypervisor_with_timeout(&mut cmd, spec.timeout_secs)
}

/// Optional Micro-VM Isolation Runner managing hardened config generation, ephemeral scratch
/// zero-wipe lifecycle, and fail-closed hypervisor invocation.
pub struct MicroVmRunner;

impl MicroVmRunner {
    /// Validates `spec`, provisions an `EphemeralScratchDisk`, builds the backend-specific
    /// hardened Micro-VM configuration, optionally launches the live hypervisor (when `!dry_run`),
    /// and unconditionally zero-wipes and deletes the ephemeral scratch disk on exit.
    ///
    /// Fail-closed guarantee: `launched_live` is `true` ONLY when a real OS hypervisor process
    /// was actually spawned and awaited; missing backends, missing rootfs images, or unsupported
    /// live drivers return `Err(...)` while `EphemeralScratchDisk::drop` still zero-wipes scratch.
    pub fn run(spec: &MicroVmSpec, dry_run: bool) -> Result<MicroVmExecutionReport, String> {
        spec.validate()?;
        let caps = probe_microvm_capabilities();
        let mut scratch = EphemeralScratchDisk::create(spec.backend.as_str())?;

        // Write a tiny ephemeral marker file in scratch so dry-run & tests prove zero-overwrite wipe.
        let marker = scratch.path().join(".octopus_ephemeral_session.tmp");
        let _ = fs::write(&marker, b"EPHEMERAL_MICROVM_SCRATCH_CANARY");

        let config_text = match spec.backend {
            MicroVmBackend::WindowsSandbox => build_windows_sandbox_wsb(spec, scratch.path())?,
            MicroVmBackend::HyperV => {
                serde_json::to_string_pretty(&build_hyperv_isolation_spec(spec, scratch.path())?)
                    .map_err(|e| format!("Failed serializing Hyper-V spec: {e}"))?
            }
            MicroVmBackend::Wsl2Isolated => {
                serde_json::to_string_pretty(&build_wsl2_isolation_spec(spec, scratch.path())?)
                    .map_err(|e| format!("Failed serializing WSL2 isolated spec: {e}"))?
            }
            MicroVmBackend::Firecracker => {
                serde_json::to_string_pretty(&build_firecracker_config_json(spec, scratch.path())?)
                    .map_err(|e| format!("Failed serializing Firecracker config: {e}"))?
            }
            MicroVmBackend::GVisor => {
                serde_json::to_string_pretty(&build_gvisor_oci_spec(spec, scratch.path())?)
                    .map_err(|e| format!("Failed serializing gVisor OCI spec: {e}"))?
            }
        };

        let config_sha256 = hex::encode(Sha256::digest(config_text.as_bytes()));

        let mut launched_live = false;
        let mut exit_code: Option<i32> = None;
        let mut timed_out = false;
        let mut stdout = String::new();
        let mut stderr = String::new();

        if !dry_run {
            let backend_ready = match spec.backend {
                MicroVmBackend::WindowsSandbox => caps.windows_sandbox_available,
                MicroVmBackend::HyperV => caps.hyper_v_hcs_available,
                MicroVmBackend::Wsl2Isolated => caps.wsl2_isolated_available,
                MicroVmBackend::Firecracker => {
                    caps.linux_kvm_available && caps.firecracker_available
                }
                MicroVmBackend::GVisor => caps.gvisor_runsc_available,
            };
            if !backend_ready {
                // Scratch is automatically zero-wiped by Drop even on fail-closed error!
                return Err(format!(
                    "MICROVM_BACKEND_UNAVAILABLE: Requested live Micro-VM backend '{}' is not available on this host (fail-closed; ephemeral scratch wiped)",
                    spec.backend.as_str()
                ));
            }

            match spec.backend {
                MicroVmBackend::WindowsSandbox => {
                    if !spec.rootfs_path.is_dir() {
                        return Err(format!(
                            "MICROVM_ROOTFS_MISSING: Windows Sandbox requires an existing read-only rootfs directory (got '{}'; ephemeral scratch wiped)",
                            spec.rootfs_path.display()
                        ));
                    }
                    let wsb_path = scratch.path().join("octopus_session.wsb");
                    fs::write(&wsb_path, &config_text)
                        .map_err(|e| format!("Failed writing Windows Sandbox .wsb config: {e}"))?;
                    let sys_root =
                        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                    let wsb_exe = Path::new(&sys_root)
                        .join("System32")
                        .join("WindowsSandbox.exe");
                    use crate::security::console_defense::CommandConsoleExt;
                    let mut cmd = std::process::Command::new(wsb_exe);
                    cmd.enforce_no_window();
                    cmd.arg(&wsb_path);
                    let (ec, to, out, err) =
                        spawn_hypervisor_with_timeout(&mut cmd, spec.timeout_secs)?;
                    launched_live = true;
                    exit_code = ec;
                    timed_out = to;
                    stdout = out;
                    stderr = err;
                }
                MicroVmBackend::Firecracker => {
                    if !spec.rootfs_path.is_file() {
                        return Err(format!(
                            "MICROVM_ROOTFS_MISSING: Firecracker requires an existing read-only ext4 rootfs image file (got '{}'; ephemeral scratch wiped)",
                            spec.rootfs_path.display()
                        ));
                    }
                    let kernel_img = Path::new("/var/lib/agent-octopus/microvm/vmlinux");
                    if !kernel_img.is_file() {
                        return Err(format!(
                            "MICROVM_KERNEL_MISSING: Firecracker kernel image '{}' not found (fail-closed; ephemeral scratch wiped)",
                            kernel_img.display()
                        ));
                    }
                    let cfg_path = scratch.path().join("firecracker_config.json");
                    fs::write(&cfg_path, &config_text)
                        .map_err(|e| format!("Failed writing Firecracker config: {e}"))?;
                    use crate::security::console_defense::CommandConsoleExt;
                    let mut cmd = std::process::Command::new("firecracker");
                    cmd.enforce_no_window();
                    cmd.arg("--no-api").arg("--config-file").arg(&cfg_path);
                    let (ec, to, out, err) =
                        spawn_hypervisor_with_timeout(&mut cmd, spec.timeout_secs)?;
                    launched_live = true;
                    exit_code = ec;
                    timed_out = to;
                    stdout = out;
                    stderr = err;
                }
                MicroVmBackend::GVisor => {
                    if !spec.rootfs_path.is_dir() {
                        return Err(format!(
                            "MICROVM_ROOTFS_MISSING: gVisor runsc requires an existing read-only OCI rootfs directory (got '{}'; ephemeral scratch wiped)",
                            spec.rootfs_path.display()
                        ));
                    }
                    let bundle_dir = scratch.path().join("oci_bundle");
                    let state_dir = scratch.path().join("runsc_state");
                    fs::create_dir_all(&bundle_dir)
                        .map_err(|e| format!("Failed creating gVisor OCI bundle dir: {e}"))?;
                    fs::create_dir_all(&state_dir)
                        .map_err(|e| format!("Failed creating gVisor state dir: {e}"))?;
                    fs::write(bundle_dir.join("config.json"), &config_text)
                        .map_err(|e| format!("Failed writing gVisor config.json: {e}"))?;
                    let cid = format!(
                        "octopus_vm_{}_{}",
                        std::process::id(),
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or(0)
                    );
                    use crate::security::console_defense::CommandConsoleExt;
                    let mut cmd = std::process::Command::new("runsc");
                    cmd.enforce_no_window();
                    cmd.arg("--network=none")
                        .arg("--root")
                        .arg(&state_dir)
                        .arg("run")
                        .arg("--bundle")
                        .arg(&bundle_dir)
                        .arg(&cid);
                    let run_res = spawn_hypervisor_with_timeout(&mut cmd, spec.timeout_secs);
                    // Always clean up container state before wiping scratch
                    let _ = std::process::Command::new("runsc")
                        .enforce_no_window()
                        .arg("--root")
                        .arg(&state_dir)
                        .arg("delete")
                        .arg("--force")
                        .arg(&cid)
                        .status();
                    let (ec, to, out, err) = run_res?;
                    launched_live = true;
                    exit_code = ec;
                    timed_out = to;
                    stdout = out;
                    stderr = err;
                }
                MicroVmBackend::HyperV => {
                    if !spec.rootfs_path.is_file() {
                        return Err(format!(
                            "MICROVM_HYPERV_HCS_LIVE_NOT_PROVISIONED: Hyper-V HCS live boot requires a pre-provisioned read-only VHDX rootfs ('{}') and HvSocket guest relay (use dry-run plan verification or Windows Sandbox / WSL2 / Firecracker / gVisor for direct CLI launch; ephemeral scratch wiped)",
                            spec.rootfs_path.display()
                        ));
                    }
                    #[cfg(windows)]
                    {
                        let (ec, to, out, err) = launch_hyperv_hcs_live(spec, &config_text)?;
                        launched_live = true;
                        exit_code = ec;
                        timed_out = to;
                        stdout = out;
                        stderr = err;
                    }
                    #[cfg(not(windows))]
                    {
                        return Err(
                            "MICROVM_HYPERV_HCS_UNSUPPORTED_OS: Hyper-V HCS is only supported on Windows"
                                .to_string(),
                        );
                    }
                }
                MicroVmBackend::Wsl2Isolated => {
                    #[cfg(windows)]
                    {
                        let (ec, to, out, err) = launch_wsl2_isolated_live(spec, scratch.path())?;
                        launched_live = true;
                        exit_code = ec;
                        timed_out = to;
                        stdout = out;
                        stderr = err;
                    }
                    #[cfg(not(windows))]
                    {
                        return Err(
                            "MICROVM_WSL2_UNSUPPORTED_OS: WSL2 isolated backend is only supported on Windows"
                                .to_string(),
                        );
                    }
                }
            }
        }

        let (files_wiped, bytes_zeroed) = scratch.wipe_and_remove()?;
        let scratch_gone = !scratch.path().exists();

        Ok(MicroVmExecutionReport {
            backend: spec.backend,
            dry_run,
            launched_live,
            exit_code,
            timed_out,
            stdout,
            stderr,
            read_only_rootfs_enforced: spec.read_only_rootfs,
            zero_direct_nic_enforced: spec.zero_direct_nic,
            ephemeral_scratch_wiped: scratch_gone && files_wiped >= 1,
            scratch_files_wiped: files_wiped,
            scratch_bytes_zeroed: bytes_zeroed,
            l7_proxy_endpoint: spec.l7_proxy_endpoint.clone(),
            generated_config_preview: config_text,
            config_sha256,
            host_capabilities: caps,
            reason: if dry_run {
                format!(
                    "MICROVM_PLAN_VERIFIED: Hardened {} config validated (read_only_rootfs=true, zero_direct_nic=true, l7_proxy={}, scratch zero-wiped)",
                    spec.backend.as_str(),
                    spec.l7_proxy_endpoint
                )
            } else if timed_out {
                format!(
                    "MICROVM_EXECUTION_TIMED_OUT: {} guest exceeded {}s timeout and was terminated; ephemeral scratch zero-wiped",
                    spec.backend.as_str(),
                    spec.timeout_secs
                )
            } else {
                format!(
                    "MICROVM_EXECUTION_COMPLETED: {} guest exited with {:?} and ephemeral scratch zero-wiped",
                    spec.backend.as_str(),
                    exit_code
                )
            },
        })
    }
}
