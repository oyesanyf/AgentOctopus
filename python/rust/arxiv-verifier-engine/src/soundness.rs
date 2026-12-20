#![forbid(unsafe_code)]
//! Nested-comment and string-literal stripping soundness / escape-hatch scanners
//! across all 8 formal verification ecosystems:
//!   - Lean 4 (`/- ... -/` nested, `--` line comments)
//!   - Rocq (`(* ... *)` nested)
//!   - Isabelle/HOL (`(* ... *)` nested + cartouches `\<open> ... \<close>`)
//!   - F* (`(* ... *)` nested + `//` line comments)
//!   - Dafny (`/* ... */`, `//` line comments)
//!   - Verus / Kani / Rust (`/* ... */` nested, `//` line comments, `r#"..."#` raw strings)
//!   - Charon + Aeneas (audits both Rust `.rs` and Lean `.lean` outputs)

use std::fs;
use std::path::Path;

/// Strips Lean 4 nested `/- ... -/` comments, `--` line comments, and string literals.
pub fn strip_lean_comments_and_strings(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;

    while i < n {
        let ch = bytes[i];
        let nxt = if i + 1 < n { bytes[i + 1] } else { 0 };

        if in_str {
            if ch == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_str = false;
            } else if ch == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if depth == 0 && ch == b'-' && nxt == b'-' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if ch == b'/' && nxt == b'-' {
            depth += 1;
            i += 2;
            continue;
        }

        if depth > 0 {
            if ch == b'-' && nxt == b'/' {
                depth -= 1;
                i += 2;
            } else {
                if ch == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if ch == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }

        // Preserve UTF-8 characters safely
        let rest = &raw[i..];
        let c = rest.chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Strips nested `(* ... *)` comments, optional `//` line comments (F*), optional Isabelle
/// cartouches `\<open> ... \<close>`, and double-quoted string literals.
pub fn strip_paren_star_comments_and_strings(
    raw: &str,
    allow_slash_line_comments: bool,
    allow_isabelle_cartouches: bool,
) -> String {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut cartouche_depth = 0usize;
    let mut in_str = false;

    while i < n {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            } else if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if allow_isabelle_cartouches && depth == 0 {
            if bytes[i..].starts_with(b"\\<open>") {
                cartouche_depth += 1;
                out.push(' ');
                i += 7;
                continue;
            }
            if cartouche_depth > 0 {
                if bytes[i..].starts_with(b"\\<close>") {
                    cartouche_depth -= 1;
                    i += 8;
                    continue;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
                continue;
            }
        }

        let nxt = if i + 1 < n { bytes[i + 1] } else { 0 };
        if allow_slash_line_comments && depth == 0 && bytes[i] == b'/' && nxt == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'(' && nxt == b'*' {
            depth += 1;
            i += 2;
            continue;
        }

        if depth > 0 {
            if bytes[i] == b'*' && nxt == b')' {
                depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }

        let c = raw[i..].chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Strips C/Rust/Dafny `//` line comments, `/* ... */` (optionally nested) block comments,
/// double-quoted string literals, and Rust raw strings `r#"..."#`.
pub fn strip_c_style_comments_and_strings(raw: &str, nested_block_comments: bool) -> String {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;

    while i < n {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            } else if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        let nxt = if i + 1 < n { bytes[i + 1] } else { 0 };
        if depth == 0 && bytes[i] == b'/' && nxt == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'/' && nxt == b'*' && (depth == 0 || nested_block_comments) {
            depth += 1;
            i += 2;
            continue;
        }

        if depth > 0 {
            if bytes[i] == b'*' && nxt == b'/' {
                depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        // Rust raw string literal `r#"..."#`
        if bytes[i] == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 1;
            while j < n && bytes[j] == b'#' {
                j += 1;
            }
            let hashes = j - (i + 1);
            if hashes > 0 && j < n && bytes[j] == b'"' {
                let mut closing = String::with_capacity(hashes + 1);
                closing.push('"');
                for _ in 0..hashes {
                    closing.push('#');
                }
                let closing_bytes = closing.as_bytes();
                let mut k = j + 1;
                while k < n && !bytes[k..].starts_with(closing_bytes) {
                    if bytes[k] == b'\n' {
                        out.push('\n');
                    }
                    k += 1;
                }
                i = (k + closing_bytes.len()).min(n);
                out.push(' ');
                continue;
            }
        }

        if bytes[i] == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
            continue;
        }

        let c = raw[i..].chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let end = abs + wb.len();
        let left_ok = abs == 0 || !is_ident_byte(hb[abs - 1]);
        let right_ok = end == hb.len() || !is_ident_byte(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn contains_word_followed_by_char(haystack: &str, word: &str, ch: char) -> bool {
    let hb = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let end = abs + word.len();
        let left_ok = abs == 0 || !is_ident_byte(hb[abs - 1]);
        if left_ok {
            let trimmed = haystack[end..].trim_start();
            if trimmed.starts_with(ch) {
                return true;
            }
        }
        start = abs + 1;
    }
    false
}

fn line_starts_with_any(haystack: &str, prefixes: &[&'static str]) -> Option<&'static str> {
    for line in haystack.lines() {
        let t = line.trim_start();
        for &p in prefixes {
            if let Some(rest) = t.strip_prefix(p) {
                if rest.is_empty()
                    || rest.starts_with(|c: char| c.is_whitespace() || c == '(' || c == ':')
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn has_isabelle_quick_and_dirty_enabled(cleaned: &str) -> bool {
    let mut start = 0usize;
    let kw = "quick_and_dirty";
    while let Some(pos) = cleaned[start..].find(kw) {
        let abs = start + pos;
        let end = abs + kw.len();
        let hb = cleaned.as_bytes();
        let left_ok = abs == 0 || !is_ident_byte(hb[abs - 1]);
        let right_ok = end == hb.len() || !is_ident_byte(hb[end]);
        if left_ok && right_ok {
            let tail = cleaned[end..].trim_start();
            if let Some(after_eq) = tail.strip_prefix('=') {
                let rhs = after_eq.trim_start();
                if rhs.starts_with("false") {
                    let after_false = &rhs[5..];
                    if after_false.is_empty()
                        || !is_ident_byte(after_false.as_bytes()[0])
                    {
                        start = end;
                        continue;
                    }
                }
            }
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Scans an in-memory prover source string for unsound escape hatches.
pub fn scan_source_str(backend: &str, filename: &str, raw: &str) -> Vec<String> {
    let norm = backend.trim().to_ascii_lowercase();
    let mut hits = Vec::new();
    let mut push = |label: &str| hits.push(format!("{filename}:{label}"));

    match norm.as_str() {
        "lean4" | "lean" => {
            let cleaned = strip_lean_comments_and_strings(raw);
            if contains_word(&cleaned, "sorry") {
                push("sorry");
            }
            if contains_word(&cleaned, "admit") {
                push("admit");
            }
            if contains_word(&cleaned, "sorryAx") {
                push("sorryAx");
            }
            if contains_word(&cleaned, "implemented_by") {
                push("implemented_by");
            }
            if line_starts_with_any(&cleaned, &["axiom", "unsafe"]).is_some() {
                push("axiom_or_unsafe");
            }
            if contains_word(&cleaned, "unsafe") {
                push("unsafe");
            }
        }
        "rocq" | "coq" => {
            let cleaned = strip_paren_star_comments_and_strings(raw, false, false);
            if contains_word_followed_by_char(&cleaned, "Admitted", '.') {
                push("Admitted");
            }
            if contains_word_followed_by_char(&cleaned, "Abort", '.') {
                push("Abort");
            }
            if contains_word(&cleaned, "admit") {
                push("admit");
            }
            if contains_word(&cleaned, "give_up") {
                push("give_up");
            }
            if line_starts_with_any(
                &cleaned,
                &[
                    "Axiom",
                    "Axioms",
                    "Local Axiom",
                    "Global Axiom",
                    "Parameter",
                    "Parameters",
                    "Conjecture",
                    "Conjectures",
                    "Hypothesis",
                    "Hypotheses",
                ],
            )
            .is_some()
            {
                push("Axiom_or_Parameter");
            }
            if cleaned.contains("Unset Guard Checking")
                || cleaned.contains("Unset Positivity Checking")
                || cleaned.contains("Unset Universe Checking")
            {
                push("Unset_Checking");
            }
        }
        "isabelle" | "isabelle_hol" => {
            let cleaned = strip_paren_star_comments_and_strings(raw, false, true);
            if contains_word(&cleaned, "sorry") || cleaned.contains("\\<sorry>") {
                push("sorry");
            }
            if contains_word(&cleaned, "oops") {
                push("oops");
            }
            if contains_word(&cleaned, "axiomatization") {
                push("axiomatization");
            }
            if line_starts_with_any(&cleaned, &["oracle"]).is_some() {
                push("oracle");
            }
            if has_isabelle_quick_and_dirty_enabled(&cleaned) {
                push("quick_and_dirty");
            }
            if contains_word(&cleaned, "skip_proofs") {
                push("skip_proofs");
            }
        }
        "fstar" | "f*" => {
            let cleaned = strip_paren_star_comments_and_strings(raw, true, false);
            if contains_word_followed_by_char(&cleaned, "admit", '(') {
                push("admit()");
            }
            if contains_word_followed_by_char(&cleaned, "magic", '(') {
                push("magic()");
            }
            if line_starts_with_any(&cleaned, &["assume val", "assume type"]).is_some() {
                push("assume_val");
            }
            if contains_word_followed_by_char(&cleaned, "assume", '(') {
                push("assume()");
            }
            if contains_word(&cleaned, "unsafe_coerce") {
                push("unsafe_coerce");
            }
        }
        "dafny" => {
            let cleaned = strip_c_style_comments_and_strings(raw, false);
            if contains_word(&cleaned, "assume") {
                push("assume");
            }
            if cleaned.contains("{:axiom") {
                push("{:axiom}");
            }
            if cleaned.contains("{:verify false") {
                push("{:verify false}");
            }
            if cleaned.contains("{:only") {
                push("{:only}");
            }
        }
        "verus" => {
            let cleaned = strip_c_style_comments_and_strings(raw, true);
            if contains_word_followed_by_char(&cleaned, "admit", '(') {
                push("admit()");
            }
            if contains_word_followed_by_char(&cleaned, "assume", '(') {
                push("assume()");
            }
            if cleaned.contains("verifier::external_body") || cleaned.contains("verifier::external")
            {
                push("verifier::external");
            }
            if contains_word_followed_by_char(&cleaned, "unsafe", '{') {
                push("unsafe_block");
            }
            if contains_word_followed_by_char(&cleaned, "todo", '!')
                || contains_word_followed_by_char(&cleaned, "unimplemented", '!')
            {
                push("unimplemented_macro");
            }
        }
        "kani" => {
            let cleaned = strip_c_style_comments_and_strings(raw, true);
            if cleaned.contains("kani::stub") {
                push("kani::stub");
            }
            if cleaned.contains("kani::assume(false)") {
                push("kani::assume(false)");
            }
            if contains_word_followed_by_char(&cleaned, "unsafe", '{') {
                push("unsafe_block");
            }
            if contains_word_followed_by_char(&cleaned, "todo", '!')
                || contains_word_followed_by_char(&cleaned, "unimplemented", '!')
            {
                push("unimplemented_macro");
            }
        }
        "aeneas" | "charon" => {
            if filename.ends_with(".lean") {
                return scan_source_str("lean4", filename, raw);
            }
            return scan_source_str("kani", filename, raw);
        }
        _ => {}
    }
    hits
}

/// Scans a slice of file paths on disk for unsound escape hatches.
pub fn scan_files(backend: &str, files: &[&Path]) -> Vec<String> {
    let mut all_hits = Vec::new();
    for &path in files {
        if let Ok(raw) = fs::read_to_string(path) {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown");
            all_hits.extend(scan_source_str(backend, name, &raw));
        }
    }
    all_hits
}
