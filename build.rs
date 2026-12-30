//! Zero-dependency Windows PE icon resource embedder for AgentOctopus binaries.
//!
//! On Windows MSVC targets, compiles a minimal Win32 resource script referencing
//! `assets/icons/agent_octopus.ico` via Windows SDK `rc.exe` and passes the resulting
//! `.res` file only to binary targets (`cargo:rustc-link-arg-bins=...`), embedding the
//! AgentOctopus desktop/taskbar icon directly inside `start.exe`, `octopus.exe`, and
//! `agent_octopus.exe` without adding any third-party build crates or mutating OS PATH.

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=assets/icons/agent_octopus.ico");
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let icon_path = manifest_dir
        .join("assets")
        .join("icons")
        .join("agent_octopus.ico");
    if !icon_path.is_file() {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env != "msvc" {
        return;
    }

    let Some(rc_exe) = locate_windows_rc_exe() else {
        println!(
            "cargo:warning=Windows SDK rc.exe not found; skipping PE icon embedding for {}",
            icon_path.display()
        );
        return;
    };

    let out_dir = match env::var("OUT_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let rc_file = out_dir.join("agent_octopus_icon.rc");
    let res_file = out_dir.join("agent_octopus_icon.res");

    // Win32 RC syntax requires escaped backslashes (or forward slashes) inside quoted paths.
    let escaped_icon = icon_path.to_string_lossy().replace('\\', "/");
    let rc_contents = format!("1 ICON \"{escaped_icon}\"\n");
    if std::fs::write(&rc_file, rc_contents).is_err() {
        return;
    }

    let status = std::process::Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status();

    if let Ok(st) = status {
        if st.success() && res_file.is_file() {
            println!("cargo:rustc-link-arg-bins={}", res_file.display());
        }
    }
}

fn locate_windows_rc_exe() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arch_dir = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if !kits_bin.is_dir() {
        return None;
    }

    let mut versions: Vec<PathBuf> = std::fs::read_dir(kits_bin)
        .ok()?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();

    for ver_dir in versions {
        let candidate = ver_dir.join(arch_dir).join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
