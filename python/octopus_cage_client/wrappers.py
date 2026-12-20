"""Drop-in @cage_guard decorator and LangChain / OpenAI / MCP tool wrappers."""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, Optional

from .client import CageClient, CageDeniedError, CageHoldRequiredError


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return repr(value)


def _enforce_and_consume(
    client: CageClient,
    action_name: str,
    principal: str,
    resource: str,
    parameters: Dict[str, Any],
    caller_authority: int = 1,
    confidence_score: float = 0.99,
    consensus_score: float = 0.95,
    fuel_cost: float = 1.0,
) -> Dict[str, Any]:
    decision = client.validate_action(
        action_name=action_name,
        principal=principal,
        resource=resource,
        parameters=_json_safe(parameters),
        caller_authority=caller_authority,
        confidence_score=confidence_score,
        consensus_score=consensus_score,
        fuel_cost=fuel_cost,
    )
    if decision.verdict not in ("Allow", "Narrow"):
        verdict_obj = decision.raw.get("verdict")
        if isinstance(verdict_obj, dict) and "RequireApproval" in verdict_obj:
            info = verdict_obj["RequireApproval"]
            raise CageHoldRequiredError(
                reason=info.get("reason", "Operator approval required"),
                approval_token=info.get("approval_token", ""),
                audit_record_hash=decision.audit_record_hash,
            )
        reason = str(verdict_obj)
        raise CageDeniedError(decision.verdict, reason, decision.audit_record_hash)
    if not decision.seal:
        raise CageDeniedError("DENY", "NoDirectBind: missing routing seal", decision.audit_record_hash)
    client.consume_seal(decision.seal, expected_action_digest=decision.action_digest)
    return decision.seal


def cage_guard(
    client: CageClient,
    action_name: Optional[str] = None,
    principal: str = "agent_default",
    resource: str = "workspace",
    caller_authority: int = 1,
    fuel_cost: float = 1.0,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing CAGE validate-action + single-use Ed25519 seal consumption before tool execution."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        effective_action = action_name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            params = {"args": [repr(a) for a in args], "kwargs": kwargs}
            _enforce_and_consume(
                client=client,
                action_name=effective_action,
                principal=principal,
                resource=resource,
                parameters=params,
                caller_authority=caller_authority,
                fuel_cost=fuel_cost,
            )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def wrap_langchain_tool(tool: Any, client: CageClient, principal: str = "langchain_agent") -> Any:
    """Wraps a LangChain BaseTool-like object's `_run` method with CAGE NoDirectBind gating."""
    orig_run = tool._run
    tool_name = getattr(tool, "name", type(tool).__name__)

    @functools.wraps(orig_run)
    def guarded_run(*args: Any, **kwargs: Any) -> Any:
        _enforce_and_consume(
            client=client,
            action_name=tool_name,
            principal=principal,
            resource=f"langchain://{tool_name}",
            parameters={"args": [repr(a) for a in args], "kwargs": kwargs},
        )
        return orig_run(*args, **kwargs)

    tool._run = guarded_run
    return tool


def wrap_openai_tool(
    tool_fn: Callable[..., Any],
    client: CageClient,
    name: Optional[str] = None,
    principal: str = "openai_agent",
) -> Callable[..., Any]:
    """Wraps an OpenAI function-calling handler with CAGE NoDirectBind gating."""
    return cage_guard(
        client=client,
        action_name=name or tool_fn.__name__,
        principal=principal,
        resource=f"openai://{name or tool_fn.__name__}",
    )(tool_fn)


def wrap_mcp_handler(
    handler: Callable[[Dict[str, Any]], Any],
    client: CageClient,
    tool_name: str,
    principal: str = "mcp_agent",
) -> Callable[[Dict[str, Any]], Any]:
    """Wraps an MCP JSON-RPC tool handler with CAGE NoDirectBind gating."""

    @functools.wraps(handler)
    def guarded(arguments: Dict[str, Any]) -> Any:
        _enforce_and_consume(
            client=client,
            action_name=tool_name,
            principal=principal,
            resource=f"mcp://{tool_name}",
            parameters=arguments or {},
        )
        return handler(arguments)

    return guarded
