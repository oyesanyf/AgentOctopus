#!/usr/bin/env bash
set -euo pipefail

WORKSPACE="${1:-.}"
ROOT="$(cd "$WORKSPACE" && pwd)"

echo "=== AgentOctopus Harness Grounding Preflight ==="
echo "Workspace: $ROOT"

REQUIRED=(
  "AGENTS.md"
  ".antigravityignore"
  ".vscode/settings.json"
  "src/harness.rs"
  "bend/LAWS.bend"
  "formal/AgentOctopusFormal/AxiomAudit.lean"
)

for rel in "${REQUIRED[@]}"; do
  if [[ ! -f "$ROOT/$rel" ]]; then
    echo "ERROR: Missing required grounding file: $rel" >&2
    exit 2
  fi
done

AGENTS_BYTES="$(wc -c < "$ROOT/AGENTS.md")"
echo "AGENTS.md size: ${AGENTS_BYTES} B (limit: 24000 B)"
if (( AGENTS_BYTES > 24000 )); then
  echo "ERROR: AGENTS.md exceeds the 24,000-byte Antigravity rule cap!" >&2
  exit 2
fi

SKILLS_COUNT="$(find "$ROOT/.agents/skills" -mindepth 2 -maxdepth 2 -name "SKILL.md" 2>/dev/null | wc -l | tr -d ' ')"
echo "Discovered skills: $SKILLS_COUNT"

OCTOPUS_BIN=""
if command -v octopus >/dev/null 2>&1; then
  OCTOPUS_BIN="$(command -v octopus)"
elif [[ -x "$ROOT/target/release/octopus" ]]; then
  OCTOPUS_BIN="$ROOT/target/release/octopus"
fi

if [[ -n "$OCTOPUS_BIN" ]]; then
  "$OCTOPUS_BIN" harness doctor --workspace "$ROOT"
  "$OCTOPUS_BIN" harness check --workspace "$ROOT"
else
  echo "Note: 'octopus' binary not built yet. Run: cargo test --offline -j 1 --test agent_harness_tests"
fi
