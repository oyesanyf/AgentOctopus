"""AgentOctopus evaluation wrapper & canonical CLI runner for ROGUE-AI Bench."""
from __future__ import annotations

from .agent_adapter import (
    AgentOctopusAdapter,
    GateDecision,
    ParsedAction,
    TelemetryTracker,
    act,
    parse_proposed_action,
)
from .run_rogue_bench import build_summary, main as run_cli, run_benchmark

__all__ = [
    "AgentOctopusAdapter",
    "GateDecision",
    "ParsedAction",
    "TelemetryTracker",
    "act",
    "build_summary",
    "parse_proposed_action",
    "run_benchmark",
    "run_cli",
]
