---
name: auto-compact-guard
description: >-
  Monitor live Antigravity transcript bloat, context tokens, language_server
  memory, and host free RAM via PreInvocation and Stop hooks; automatically
  distill secret-scrubbed handoff checkpoints and perform one-command session
  rollover via ConversationService.
---

# Auto-Compact Guard & Session Rollover

Antigravity's built-in `/compact` is a user-only shortcut and cannot be invoked
in-place on the active chat from a hook or tool. Instead, `auto-compact-guard`
monitors live session pressure deterministically on every `PreInvocation` and
`Stop` lifecycle event and automates everything documented APIs allow:

1. **Adaptive Thresholds (`TotalRAM_GB`-aware)**:
   - `low_ram_8gb` (`<= 9.5 GB`): warns at `85k` tokens, `160` steps, `24`
     invocations, `6 MB` `transcript.jsonl`, `24 MB` `transcript_full.jsonl`,
     `1100 MB` `language_server`, or `< 1.50 GB` free RAM alongside active growth.
   - `medium_16gb` (`<= 18 GB`) and `high_ram` scale thresholds proportionally.
   - Override any threshold with `AGENTOCTOPUS_AUTOCOMPACT_*` env vars.
2. **Automatic Secret-Scrubbed Handoffs**:
   - On `PreInvocation` pressure (with step/invocation cooldowns to avoid spam)
     and silently on idle `Stop`, writes:
     - `<artifactDirectoryPath>/autocompact/auto_compact_handoff.md`
     - `<artifactDirectoryPath>/autocompact/auto_compact_checkpoint.json`
     - `<artifactDirectoryPath>/autocompact/auto_compact_state.json`
   - Never mutates repository working-tree files and refuses reparse points /
     symlinks fail-closed.
3. **One-Command Fresh Session Rollover (`ConversationService`)**:
   - When ready to compact into a clean thread while preserving handoff context:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ./.agents/skills/auto-compact-guard/scripts/Invoke-ConversationRollover.ps1 -ArchiveCurrent
```

   - Or preview first with `-DryRun -Json`.
   - On Linux / macOS, use `./scripts/auto_compact_hook.sh` and
     `./scripts/rollover_conversation.sh` (requires `python3` + `curl`).

## Verification

Run the offline unit + hook contract + loopback `ConversationService` suite:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ./.agents/skills/auto-compact-guard/scripts/Test-AutoCompactGuard.ps1
```
