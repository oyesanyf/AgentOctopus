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

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Strips Rust line/block comments and string/raw-string literals while preserving newlines,
/// so line numbers remain 1:1 with the source file for exact diagnostics.
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // Line comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r#"..."# or br#"..."#
        let raw_start = if bytes[i] == b'r' {
            Some(i + 1)
        } else if i + 1 < len && bytes[i] == b'b' && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            // Ensure not part of an identifier (e.g. `err`)
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let mut hashes = 0usize;
                while j < len && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    j += 1;
                    out.push_str("\"\"");
                    while j < len {
                        if bytes[j] == b'\n' {
                            out.push('\n');
                            j += 1;
                        } else if bytes[j] == b'"' {
                            let mut h = 0usize;
                            while j + 1 + h < len && h < hashes && bytes[j + 1 + h] == b'#' {
                                h += 1;
                            }
                            if h == hashes {
                                j += 1 + hashes;
                                break;
                            }
                            j += 1;
                        } else {
                            j += 1;
                        }
                    }
                    i = j;
                    continue;
                }
            }
        }
        // Standard string literal
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        out.push('\n');
                    }
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_non_windows_cfg_attr(attr_line: &str) -> bool {
    let compact: String = attr_line.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.starts_with("#[cfg(") {
        return false;
    }
    if compact.contains("not(windows)") || compact.contains("not(target_os=\"windows\")") {
        return true;
    }
    if compact.contains("target_os=\"windows\"") {
        return false;
    }
    if compact == "#[cfg(unix)]" || compact.contains("all(unix,") || compact.contains(",unix)") {
        return true;
    }
    if compact.contains("not(target_os=") || compact.contains("not(any(") {
        return false;
    }
    // Positive non-Windows OS gates that never compile on Windows targets
    compact.contains("target_os=\"linux\"")
        || compact.contains("target_os=\"macos\"")
        || compact.contains("target_os=\"freebsd\"")
        || compact.contains("target_os=\"openbsd\"")
        || compact.contains("target_os=\"netbsd\"")
}

fn is_cfg_test_attr(attr_line: &str) -> bool {
    let compact: String = attr_line.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[cfg(test)]"
}

#[test]
fn every_windows_command_spawn_in_src_enforces_create_no_window() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected Rust source files under src/");

    let guard_markers = [
        ".enforce_no_window()",
        "CommandConsoleExt::enforce_no_window",
        "CREATE_NO_WINDOW",
        "0x0800_0000",
        "0x08000000",
        "configure_hidden_cmd",
        "spawn_hidden(",
        "output_hidden(",
        "status_hidden(",
        "spawn_hidden_tokio(",
        ".spawn_logged(",
        ".output_logged(",
        ".status_logged(",
        "record_hidden_spawn(",
    ];

    let mut violations = Vec::new();

    for path in files {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        let stripped = strip_comments_and_strings(&raw);
        let raw_lines: Vec<&str> = raw.lines().collect();
        let lines: Vec<&str> = stripped.lines().collect();

        // Track brace depth of skipped #[cfg(test)] and non-Windows #[cfg(...)] items.
        // Inspect `raw_lines` for #[cfg(...)] string values (since `stripped` blanks strings),
        // while requiring `stripped` to still contain `#[cfg(` so commented-out attrs never skip.
        let mut brace_depth: i32 = 0;
        let mut pending_skip = false;
        let mut skip_until_depth: Option<i32> = None;
        let mut cfg_accum = String::new();

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

            if !cfg_accum.is_empty() {
                if !trimmed.is_empty() {
                    cfg_accum.push_str(raw_trimmed);
                }
            } else if trimmed.starts_with("#[cfg(") {
                cfg_accum.push_str(raw_trimmed);
            }

            if !cfg_accum.is_empty() && cfg_accum.contains(']') {
                if skip_until_depth.is_none()
                    && (is_cfg_test_attr(&cfg_accum) || is_non_windows_cfg_attr(&cfg_accum))
                {
                    pending_skip = true;
                }
                cfg_accum.clear();
            }

            let opens = line.bytes().filter(|&b| b == b'{').count() as i32;
            let closes = line.bytes().filter(|&b| b == b'}').count() as i32;

            if pending_skip && opens > 0 {
                skip_until_depth = Some(brace_depth);
                pending_skip = false;
            } else if pending_skip && trimmed.ends_with(';') {
                // Single-statement cfg item (e.g. `use ...;` or `mod ...;`)
                pending_skip = false;
                continue;
            }

            let currently_skipped = skip_until_depth.is_some();

            if !currently_skipped && line.contains("Command::new(") {
                let end = (idx + 28).min(lines.len());
                let window = lines[idx..end].join("\n");
                let has_guard = guard_markers.iter().any(|m| window.contains(m));
                if !has_guard {
                    violations.push(format!("{}:{}: {}", path.display(), idx + 1, raw_trimmed));
                }
            }

            brace_depth += opens - closes;
            if let Some(target_depth) = skip_until_depth {
                if brace_depth <= target_depth {
                    skip_until_depth = None;
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Found Windows-reachable Command::new() sites in src/ without CREATE_NO_WINDOW / hidden-spawn guard:\n{}",
        violations.join("\n")
    );
}

#[test]
fn every_win32_createprocess_call_in_src_references_create_no_window() {
    let mut files = Vec::new();
    collect_rs_files(std::path::Path::new("src"), &mut files);
    files.sort();

    let mut violations = Vec::new();
    for path in files {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        let stripped = strip_comments_and_strings(&raw);
        let lines: Vec<&str> = stripped.lines().collect();

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("fn ") || trimmed.starts_with("pub fn ") {
                continue;
            }
            if line.contains("CreateProcessW(") || line.contains("CreateProcessAsUserW(") {
                let start = idx.saturating_sub(20);
                let end = (idx + 20).min(lines.len());
                let window = lines[start..end].join("\n");
                if !window.contains("CREATE_NO_WINDOW") {
                    violations.push(format!(
                        "{}:{}: {}",
                        path.display(),
                        idx + 1,
                        raw.lines().nth(idx).unwrap_or("").trim()
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Found Win32 CreateProcessW / CreateProcessAsUserW call(s) missing CREATE_NO_WINDOW:\n{}",
        violations.join("\n")
    );
}
