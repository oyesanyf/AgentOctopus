#!/usr/bin/env bash
set -euo pipefail

# POSIX PreInvocation / Stop hook companion for auto-compact-guard.
# Reads Antigravity hook JSON on stdin, checks transcript/RAM thresholds, writes
# auto_compact_handoff.md + auto_compact_checkpoint.json in artifactDirectoryPath,
# and emits {} or a PreInvocation systemMessage reminder with cooldown hysteresis.

if ! command -v python3 >/dev/null 2>&1; then
  printf '{}\n'
  exit 0
fi

python3 - <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

def redact(text: str, max_len: int = 220) -> str:
    if not text:
        return ""
    text = re.sub(r"(?i)(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[REDACTED_TOKEN]", text)
    text = re.sub(r"(?i)(x-antigravity-csrf-token\s*[:=]\s*[\"']?)[A-Za-z0-9\-._~+/=]{8,}([\"']?)", r"\1[REDACTED_CSRF]\2", text)
    text = re.sub(r"(?i)(ANTIGRAVITY_CSRF_TOKEN\s*[:=]\s*[\"']?)[A-Za-z0-9\-._~+/=]{8,}([\"']?)", r"\1[REDACTED_CSRF]\2", text)
    text = re.sub(r"(?i)((?:api[_-]?key|access[_-]?token|secret|password|csrf[_-]?token|bearer)\s*[:=]\s*[\"']?)[A-Za-z0-9\-._~+/=]{12,}([\"']?)", r"\1[REDACTED_SECRET]\2", text)
    for pat in (
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        r"\bsk-[A-Za-z0-9\-_]{16,}\b",
        r"\bAIza[0-9A-Za-z\-_]{20,}\b",
    ):
        text = re.sub(pat, "[REDACTED_KEY]", text)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = re.sub(r" {2,}", " ", text).strip()
    if max_len > 3 and len(text) > max_len:
        return text[: max_len - 3].rstrip() + "..."
    return text

def safe_non_symlink(path: str) -> bool:
    if not path or "\x00" in path:
        return False
    cur = os.path.abspath(path)
    while True:
        if os.path.islink(cur):
            return False
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return True

def mem_info_gb():
    total_gb, free_gb = 16.0, 4.0
    if os.path.exists("/proc/meminfo"):
        vals = {}
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    num = parts[1].strip().split()[0]
                    if num.isdigit():
                        vals[parts[0]] = int(num)
        if "MemTotal" in vals:
            total_gb = round(vals["MemTotal"] / (1024 * 1024), 2)
        if "MemAvailable" in vals:
            free_gb = round(vals["MemAvailable"] / (1024 * 1024), 2)
    return free_gb, total_gb

def main():
    raw = sys.stdin.read()
    if not raw.strip():
        print("{}")
        return
    try:
        payload = json.loads(raw)
    except Exception:
        print("{}")
        return

    event = payload.get("hookEventName", "")
    if event not in ("PreInvocation", "Stop"):
        print("{}")
        return

    conv_id = str(payload.get("conversationId") or "unknown")
    transcript_path = str(payload.get("transcriptPath") or "")
    artifact_dir = str(payload.get("artifactDirectoryPath") or "")
    inv_num = int(payload.get("invocationNum") or 0)
    cwd = str(payload.get("cwd") or (payload.get("workspacePaths") or ["."])[0] or ".")

    state_dir = (
        os.path.join(artifact_dir, "autocompact")
        if artifact_dir
        else os.path.join(tempfile.gettempdir(), "agentoctopus-autocompact", re.sub(r"[^A-Za-z0-9_-]", "_", conv_id))
    )
    if not safe_non_symlink(state_dir):
        print("{}")
        return

    free_gb, total_gb = mem_info_gb()
    max_tokens = 85000 if total_gb <= 9.5 else (120000 if total_gb <= 18.0 else 160000)
    max_steps = 160 if total_gb <= 9.5 else (260 if total_gb <= 18.0 else 400)
    max_inv = 24 if total_gb <= 9.5 else (35 if total_gb <= 18.0 else 50)
    max_trans_mb = 6.0 if total_gb <= 9.5 else (12.0 if total_gb <= 18.0 else 20.0)
    min_free_gb = 1.5 if total_gb <= 9.5 else (2.0 if total_gb <= 18.0 else 2.5)

    steps = 0
    trans_mb = 0.0
    trans_full_mb = 0.0
    ctx_tokens = 0
    user_reqs = []
    actions = []

    if transcript_path and os.path.isfile(transcript_path) and safe_non_symlink(transcript_path):
        trans_mb = round(os.path.getsize(transcript_path) / (1024 * 1024), 3)
        full_p = os.path.join(os.path.dirname(transcript_path), "transcript_full.jsonl")
        if os.path.isfile(full_p) and safe_non_symlink(full_p):
            trans_full_mb = round(os.path.getsize(full_p) / (1024 * 1024), 3)
        with open(transcript_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if not line.strip():
                    continue
                steps += 1
                if '"USER_INPUT"' in line or '"PLANNER_RESPONSE"' in line:
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    if obj.get("type") == "USER_INPUT":
                        c = str(obj.get("content") or "")
                        m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", c, re.S)
                        s = redact(m.group(1) if m else c)
                        if s and s != "/compact":
                            user_reqs.append(s)
                            user_reqs = user_reqs[-6:]
                    elif obj.get("type") == "PLANNER_RESPONSE":
                        ctx_tokens = int(obj.get("input_tokens") or 0) + int(obj.get("cache_read_tokens") or 0) + int(obj.get("output_tokens") or 0)
                        tcs = [tc.get("name") for tc in (obj.get("tool_calls") or []) if isinstance(tc, dict) and tc.get("name")]
                        if tcs:
                            actions.append(f"step={obj.get('step_index', '?')} tools={','.join(tcs)}")
                            actions = actions[-6:]

    reasons = []
    severity = "Normal"
    if ctx_tokens >= max_tokens:
        reasons.append(f"context_tokens={ctx_tokens} >= {max_tokens}")
        severity = "Critical" if ctx_tokens >= int(max_tokens * 1.35) else "Warning"
    if steps >= max_steps:
        reasons.append(f"transcript_steps={steps} >= {max_steps}")
        severity = "Critical" if steps >= int(max_steps * 1.5) else ("Warning" if severity == "Normal" else severity)
    if inv_num >= max_inv:
        reasons.append(f"invocation_num={inv_num} >= {max_inv}")
        if severity == "Normal":
            severity = "Warning"
    if trans_mb >= max_trans_mb:
        reasons.append(f"transcript_mb={trans_mb} >= {max_trans_mb}")
        if severity == "Normal":
            severity = "Warning"
    if free_gb < min_free_gb and (steps >= 45 or ctx_tokens >= 40000 or trans_mb >= 2.0):
        reasons.append(f"low_free_ram_gb={free_gb} < {min_free_gb}")
        if severity == "Normal":
            severity = "Warning"

    state_file = os.path.join(state_dir, "auto_compact_state.json")
    prev_state = {}
    if os.path.isfile(state_file) and safe_non_symlink(state_file):
        try:
            with open(state_file, "r", encoding="utf-8") as sf:
                prev_state = json.load(sf)
        except Exception:
            prev_state = {}

    if event == "Stop":
        fully_idle = bool(payload.get("fullyIdle", True))
        prev_cp = int(prev_state.get("lastCheckpointStep", -1))
        should_save = fully_idle and (severity != "Normal" or (steps >= 12 and steps != prev_cp))
    else:
        should_save = severity != "Normal"

    if not should_save:
        print("{}")
        return

    os.makedirs(state_dir, exist_ok=True)
    handoff_path = os.path.join(state_dir, "auto_compact_handoff.md")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    md = "\n".join([
        "# Auto-Compact Session Handoff",
        "",
        f"- **Generated (UTC)**: {now_iso}",
        f"- **Conversation ID**: `{conv_id}`",
        f"- **Severity**: **{severity}** ({'; '.join(reasons) or 'idle checkpoint'})",
        f"- **Context Telemetry**: tokens={ctx_tokens}, steps={steps}, transcript_mb={trans_mb}, transcript_full_mb={trans_full_mb}, free_ram_gb={free_gb}/{total_gb}",
        "",
        "## Recent User Requests",
        *(f"- {u}" for u in (user_reqs or ["(none)"])),
        "",
        "## Latest Agent Actions",
        *(f"- {a}" for a in (actions or ["(none)"])),
        "",
    ])
    if safe_non_symlink(handoff_path):
        with open(handoff_path, "w", encoding="utf-8") as hf:
            hf.write(md)

    prev_sev = str(prev_state.get("lastWarnSeverity") or "")
    prev_step = int(prev_state.get("lastWarnStep") or 0)
    prev_inv = int(prev_state.get("lastWarnInvocation") or 0)
    notify = (
        event == "PreInvocation"
        and severity != "Normal"
        and (
            not prev_sev
            or (prev_sev != "Critical" and severity == "Critical")
            or (steps - prev_step) >= 24
            or (inv_num - prev_inv) >= 6
        )
    )

    next_state = {
        "conversationId": conv_id,
        "lastCheckpointStep": steps,
        "lastCheckpointUtc": now_iso,
        "lastWarnSeverity": severity if notify else prev_sev,
        "lastWarnStep": steps if notify else prev_step,
        "lastWarnInvocation": inv_num if notify else prev_inv,
        "handoffPath": handoff_path,
    }
    if safe_non_symlink(state_file):
        with open(state_file, "w", encoding="utf-8") as sf:
            json.dump(next_state, sf, indent=2)

    if not notify:
        print("{}")
        return

    reason_text = "; ".join(reasons)
    out = {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": f"AUTO-COMPACT GUARD ({severity}): {reason_text}. Handoff saved to {handoff_path}. Finish cleanly and recommend /compact or rollover_conversation.sh.",
                    "metadata": {
                        "user_markdown": f"**[Auto-Compact Guard ({severity})]** {reason_text}. Handoff saved to `{handoff_path}`. Run `/compact` or `./.agents/skills/auto-compact-guard/scripts/rollover_conversation.sh --archive-current`."
                    },
                }
            }
        ]
    }
    print(json.dumps(out))

if __name__ == "__main__":
    main()
PY
