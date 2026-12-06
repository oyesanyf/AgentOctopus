#!/usr/bin/env bash
set -euo pipefail

# POSIX one-command ConversationService rollover helper for auto-compact-guard.

HANDOFF_PATH=""
TASK=""
TITLE=""
MODEL="flash"
ARCHIVE_CURRENT=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --handoff) HANDOFF_PATH="${2:?}"; shift 2 ;;
    --task) TASK="${2:?}"; shift 2 ;;
    --title) TITLE="${2:?}"; shift 2 ;;
    --model) MODEL="${2:?}"; shift 2 ;;
    --archive-current) ARCHIVE_CURRENT=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

CONV_ID="${ANTIGRAVITY_CONVERSATION_ID:-}"
APP_DIR="${ANTIGRAVITY_APP_DATA_DIR:-${HOME}/.gemini/antigravity}"
if [[ -z "$HANDOFF_PATH" && -n "$CONV_ID" ]]; then
  CAND="$APP_DIR/brain/$CONV_ID/autocompact/auto_compact_handoff.md"
  if [[ -f "$CAND" && ! -L "$CAND" ]]; then
    HANDOFF_PATH="$CAND"
  fi
fi

DIGEST=""
if [[ -n "$HANDOFF_PATH" ]]; then
  if [[ -L "$HANDOFF_PATH" || ! -f "$HANDOFF_PATH" ]]; then
    echo "Refused unsafe or missing handoff file: $HANDOFF_PATH" >&2
    exit 2
  fi
  DIGEST="$(head -c 6000 "$HANDOFF_PATH")"
else
  DIGEST="Resuming compacted session from $(pwd) (no saved auto_compact_handoff.md found yet)."
fi

PROMPT_TEXT="Continuing from compacted context handoff:\n\n${DIGEST}"
if [[ -n "$TASK" ]]; then
  PROMPT_TEXT="Next task: ${TASK}\n\n${PROMPT_TEXT}"
fi
if [[ -z "$TITLE" ]]; then
  TITLE="Compact Handoff ($(date -u +%Y-%m-%d_%H:%M))"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for safe JSON payload construction." >&2
  exit 2
fi

CREATE_JSON="$(
  TITLE_ENV="$TITLE" MODEL_ENV="$MODEL" PROMPT_ENV="$PROMPT_TEXT" PROJECT_ENV="${ANTIGRAVITY_PROJECT_ID:-}" \
  python3 - <<'PY'
import json, os
body = {
    "title": os.environ["TITLE_ENV"],
    "model": os.environ["MODEL_ENV"],
    "tags": ["auto-compacted"],
    "prompt": [{"text": os.environ["PROMPT_ENV"]}],
}
if os.environ.get("PROJECT_ENV"):
    body["projectId"] = os.environ["PROJECT_ENV"]
print(json.dumps(body))
PY
)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '%s\n' "$CREATE_JSON"
  exit 0
fi

: "${ANTIGRAVITY_LS_ADDRESS:?ANTIGRAVITY_LS_ADDRESS must be set}"
: "${ANTIGRAVITY_CSRF_TOKEN:?ANTIGRAVITY_CSRF_TOKEN must be set}"

RESP="$(curl -sS -X POST \
  "http://${ANTIGRAVITY_LS_ADDRESS}/product.v1.ConversationService/CreateConversation" \
  -H "Content-Type: application/json" \
  -H "Connect-Protocol-Version: 1" \
  -H "x-antigravity-csrf-token: ${ANTIGRAVITY_CSRF_TOKEN}" \
  -d "$CREATE_JSON")"

printf '%s\n' "$RESP"

if [[ "$ARCHIVE_CURRENT" -eq 1 && -n "$CONV_ID" ]]; then
  curl -sS -X POST \
    "http://${ANTIGRAVITY_LS_ADDRESS}/product.v1.ConversationService/UpdateConversation" \
    -H "Content-Type: application/json" \
    -H "Connect-Protocol-Version: 1" \
    -H "x-antigravity-csrf-token: ${ANTIGRAVITY_CSRF_TOKEN}" \
    -d "{\"conversationId\":\"${CONV_ID}\",\"annotations\":{\"archived\":true,\"tags\":[\"compacted-source\"]}}" >/dev/null
fi
