//! Zero-DOS-Window Invariant Regression Tests.
//!
//! Guarantees that AgentOctopus desktop/daemon binaries NEVER flash a Windows DOS/console
//! window (`conhost.exe`) or spawn `explorer.exe` / `cmd.exe` when launched or enforcing sandboxes.

#[cfg(target_os = "windows")]
use std::path::Path;

#[test]
fn desktop_and_daemon_binaries_declare_windows_gui_subsystem() {
    for bin_src in [
        "src/bin/start.rs",
        "src/bin/octopus_sentinel.rs",
        "src/bin/octopus_supervisor.rs",
        "src/bin/octopus_worker.rs",
    ] {
        let content = std::fs::read_to_string(bin_src)
            .unwrap_or_else(|e| panic!("failed reading {bin_src}: {e}"));
        assert!(
            content.contains(r#"#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]"#),
            "{bin_src} must declare windows_subsystem = \"windows\" so zero DOS console window opens on Windows"
        );
    }
}

#[test]
fn no_explorer_process_spawn_for_browser_launch() {
    for src in ["src/bin/start.rs", "src/main.rs", "src/cli/mod.rs"] {
        let content =
            std::fs::read_to_string(src).unwrap_or_else(|e| panic!("failed reading {src}: {e}"));
        assert!(
            !content.contains(r#"Command::new("explorer")"#),
            "{src} must open dashboard URLs via Win32 ShellExecuteW, never Command::new(\"explorer\")"
        );
    }
}

#[test]
fn windows_sandbox_icacls_and_createprocess_enforce_create_no_window() {
    let content = std::fs::read_to_string("src/security/windows_sandbox.rs")
        .expect("read src/security/windows_sandbox.rs");

    // Either native Win32 ACL APIs replaced icacls completely (0 subprocesses) or every icacls call enforces no window
    let icacls_sites = content.matches(r#"Command::new("icacls")"#).count();
    let no_win_sites = content.matches(".enforce_no_window()").count();
    assert!(
        icacls_sites == 0 || no_win_sites >= icacls_sites,
        "Expected all {icacls_sites} icacls Command::new sites to invoke .enforce_no_window() (found {no_win_sites})"
    );

    // The piped AppContainer CreateProcessW call must include CREATE_NO_WINDOW
    assert!(
        !content.contains(
            "EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,"
        ),
        "Piped AppContainer CreateProcessW must include CREATE_NO_WINDOW to prevent flashing DOS windows"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn compiled_start_exe_pe_header_is_windows_gui_subsystem_if_present() {
    let src_mtime = std::fs::metadata("src/bin/start.rs")
        .and_then(|m| m.modified())
        .ok();
    for candidate in ["target/release/start.exe", "target/debug/start.exe"] {
        let path = Path::new(candidate);
        if !path.is_file() {
            continue;
        }
        if let (Some(src_t), Ok(bin_t)) = (
            src_mtime,
            std::fs::metadata(path).and_then(|m| m.modified()),
        ) {
            if bin_t < src_t {
                continue;
            }
        }
        let bytes = std::fs::read(path).expect("read start.exe");
        assert!(
            bytes.len() > 0x100 && &bytes[0..2] == b"MZ",
            "invalid DOS header in {candidate}"
        );
        let pe_off =
            u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
        assert!(
            &bytes[pe_off..pe_off + 4] == b"PE\0\0",
            "invalid PE signature in {candidate}"
        );
        let opt_off = pe_off + 24;
        // Optional header Subsystem field is at offset 68 for both PE32 and PE32+
        let subsystem = u16::from_le_bytes([bytes[opt_off + 68], bytes[opt_off + 69]]);
        assert_eq!(
            subsystem, 2,
            "{candidate} PE Subsystem must be IMAGE_SUBSYSTEM_WINDOWS_GUI (2), got {subsystem} (3 = DOS console)"
        );
    }
}
