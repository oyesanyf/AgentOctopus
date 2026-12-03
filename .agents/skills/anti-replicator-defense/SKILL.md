---
name: anti-replicator-defense
description: >-
  Implement, audit, and test AgentOctopus's 5 anti-replicator, prompt-worm,
  and autonomous digital slime-mold hardening upgrades plus the 4 host/network
  hardening practices. Use when modifying lateral movement blocking, weight
  exfiltration guards, persistence/egress drift watchdogs, outbound worm
  inspection, or Micro-VM isolation.
---

# Anti-Replicator & Digital Slime-Mold Defense Runbook

## 1. The 5 Implemented Defense Upgrades

1. **LAN / IoT Lateral-Movement Blocker**:
   - Files: `src/security/host_network_isolation.rs`, `src/security/active_sockets.rs`
   - Default-on per-process blocking of RFC1918 (`10/8`, `172.16/12`, `192.168/16`,
     `fc00::/7`, IPv4-mapped IPv6), Cloud IMDS (`169.254.0.0/16`, `fe80::/10`),
     mDNS/UPnP/SSDP multicast, and pivot ports (`22, 23, 445, 554, 1883, 2375,
     3389, 5555, 11434`).
   - Auto-trips Ring-4 quarantine in `SentinelSupervisor` on multi-IP/port probing
     while avoiding false positives on Windows `UDP_ACTIVE` (`0.0.0.0:0`).
2. **Model-Weight & Self-Copy Exfiltration Guard**:
   - Files: `src/security/file_lineage.rs`, `src/security/dlp_lineage.rs`,
     `src/security/exec_sensor.rs`
   - Tags `*.gguf`, `*.safetensors`, `*.onnx`, `*.pt`, `*.bin`, `AGENTS.md`/prompt
     harnesses, and SSH/cloud keys as non-egressable (tracked by both path and
     SHA-256 content digest, immune to repo-taint exemptions).
   - Blocks inference server spawns (`llama-server`, `ollama serve`, `vllm`),
     transfer/tunnel binaries (`scp`, `rsync`, `ssh`, `nc`, `curl -T`), PowerShell
     `-EncodedCommand`, and self-copying executables (`cp /proc/self/exe`, `Copy-Item`).
3. **Persistence & Slow-Rate (24h–7d) Drift Watchdog**:
   - Files: `src/security/persistence_watchdog.rs`, `src/cli/proxy.rs`,
     `src/security/active_sockets.rs`
   - Monitors Windows Scheduled Tasks (including non-elevated `schtasks` CSV
     fallback + localized statuses), Run/RunOnce + WOW6432Node, Startup folders,
     Services, WMI subscriptions, SSH `authorized_keys`, Linux cron/systemd, and
     macOS LaunchAgents/Daemons.
   - Enforces 24h & 7d rolling egress budgets inside the L7 HTTP proxy (`HTTP 429`
     fail-closed before leaking upstream responses) and alerts on non-allowlisted
     `LISTEN` sockets (checking image path, not just basename).
4. **Outbound Prompt-Worm Inspection + Formal Bend 2 `ReplicationOp` Law**:
   - Files: `src/security/agentjacking_guard.rs`, `src/security/abibo_physics/mcp_gateway.rs`,
     `src/security/bend_proof_gate.rs`, `bend/{LAWS,Containment,PROOF}.bend`
   - Inspects outbound emails, PRs, tickets, shared docs, and agent memory through
     `AgentjackingGuard` + ABIBO Perplexity (blocking self-propagating prompts,
     hidden HTML comments, GhostJacking invisible Unicode, and GCG suffixes).
   - Enforces 6 formal `ReplicationOp` laws in Bend 2 (50 total laws) requiring
     verified HITL `HumanWorkReset` and untainted state.
5. **Optional Micro-VM Isolation Tier**:
   - Files: `src/security/microvm_runner.rs`, `src/cli/run.rs` (`--sandbox microvm`)
   - Enforces read-only rootfs, zero-wiped ephemeral scratch disk on exit, zero
     direct NIC, and loopback/vsock/unix L7 proxy-only networking across Windows
     Sandbox (`.wsb`), Hyper-V, Firecracker, and gVisor. Fails closed if backend
     hypervisor binaries are unavailable.

## 2. Host & Network Hardening Checklist (Zero Code Required)

Always remind operators deploying untrusted agents to pair AgentOctopus with:
1. Isolate IoT devices on a separate VLAN / Guest Wi-Fi with AP client isolation.
2. Bind local inference servers strictly to loopback (`OLLAMA_HOST=127.0.0.1:11434`, never `0.0.0.0`).
3. Strip cloud VM-provisioning IAM roles, default `~/.ssh` keys, and enforce hard low billing caps on agent API keys.
4. Run untrusted agents in `suggest_only` / HITL-required mode for shell commands, package installs, git pushes, and first-time external hosts.

## 3. Verification Commands

```powershell
$env:CARGO_BUILD_JOBS = "1"; $env:CARGO_INCREMENTAL = "0"
cargo test --offline -j 1 --test anti_replicator_hardening_tests
cargo test --offline -j 1 --test bend_proof_gate_tests
```

Verify cross-OS hygiene: gate any Windows-only constants or imports with `#[cfg(windows)]`.
