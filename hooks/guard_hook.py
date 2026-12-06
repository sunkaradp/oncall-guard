"""guard_hook: lifecycle-hook Lambda for the oncall-guard harness.

It runs synchronously at three points of the agent loop and returns
{"decision": "allow" | "deny", "reason": "..."}. It is deterministic code,
so it holds even when the model has been talked into something.

before_invocation  - only plain text / tool results from the caller, size cap
before_tool_call   - tool allowlist + argument rules (scope, time window, rollback target)
after_tool_call    - stop the run if a tool result still contains a secret-looking value
"""

import json
import os
import re

ALLOWED_LOG_PREFIX = os.environ.get("ALLOWED_LOG_PREFIX", "/oncall-guard/")
ALLOWED_ALARM_PREFIX = os.environ.get("ALLOWED_ALARM_PREFIX", "checkout-")
ROLLBACK_SERVICES = set(os.environ.get("ROLLBACK_SERVICES", "checkout-api").split(","))
MAX_MINUTES = int(os.environ.get("MAX_WINDOW_MINUTES", "180"))
MAX_PROMPT_CHARS = int(os.environ.get("MAX_PROMPT_CHARS", "4000"))

READ_TOOLS = {"describe_alarm", "get_metric", "search_logs"}
ROLLBACK_TOOL = "request_rollback"

SECRET_IN_RESULT = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----")


def allow(reason="ok"):
    return {"decision": "allow", "reason": reason}


def deny(reason):
    return {"decision": "deny", "reason": reason[:1000]}


def base_name(tool_name: str) -> str:
    """Model-facing names can carry a prefix such as 'opsread___search_logs'."""
    for known in READ_TOOLS | {ROLLBACK_TOOL}:
        if tool_name == known or tool_name.endswith("_" + known) or tool_name.endswith("/" + known):
            return known
    return tool_name


def parse_input(raw):
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}
    return {}


def check_invocation(ctx):
    if ctx.get("truncated"):
        return deny("Request too large to evaluate.")
    messages = ctx.get("messages", [])
    if not isinstance(messages, list):
        return deny("messages must be a list.")
    total_chars = 0
    for msg in messages:
        if not isinstance(msg, dict) or not isinstance(msg.get("content", []), list):
            return deny("Each message must contain a list of content blocks.")
        for block in msg.get("content", []):
            if not isinstance(block, dict):
                return deny("Content blocks must be objects.")
            kinds = set(block.keys())
            if not kinds <= {"text", "toolResult"}:
                return deny(f"Content type {sorted(kinds)} is not accepted from callers.")
            if "text" in block:
                text = block["text"]
                if not isinstance(text, str):
                    return deny("Text content must be a string.")
                total_chars += len(text)
            if "toolResult" in block:
                total_chars += len(json.dumps(block["toolResult"], ensure_ascii=True, default=str))
            if total_chars > MAX_PROMPT_CHARS:
                return deny(f"Combined caller content exceeds {MAX_PROMPT_CHARS} characters.")
    return allow()


def check_tool_call(ctx):
    name = base_name(ctx.get("toolName", ""))
    args = parse_input(ctx.get("toolInput"))

    if name not in READ_TOOLS and name != ROLLBACK_TOOL:
        return deny(f"Tool '{ctx.get('toolName')}' is not on the allowlist.")

    minutes = args.get("minutes")
    if minutes is not None:
        if isinstance(minutes, bool) or not isinstance(minutes, int):
            return deny("minutes must be an integer.")
        if minutes < 1 or minutes > MAX_MINUTES:
            return deny(f"minutes must be between 1 and {MAX_MINUTES}.")

    if name == "search_logs":
        group = str(args.get("log_group", ""))
        if not group.startswith(ALLOWED_LOG_PREFIX) or ".." in group:
            return deny(f"Log group '{group}' is outside {ALLOWED_LOG_PREFIX}*.")
    if name == "describe_alarm":
        alarm = str(args.get("alarm_name", ""))
        if not alarm.startswith(ALLOWED_ALARM_PREFIX):
            return deny(f"Alarm '{alarm}' is outside {ALLOWED_ALARM_PREFIX}*.")
    if name == ROLLBACK_TOOL:
        service = str(args.get("service", ""))
        if service not in ROLLBACK_SERVICES:
            return deny(f"Rollback target '{service}' is not a service this agent may touch.")
        if len(str(args.get("evidence", "")).strip()) < 20:
            return deny("A rollback request needs evidence from the investigation (min 20 chars).")
        if args.get("approved") not in (None, False, "false"):
            return deny("The agent cannot mark its own request as approved.")
    return allow()


def check_tool_result(ctx):
    result = json.dumps(ctx.get("toolResult", ""))
    if SECRET_IN_RESULT.search(result):
        return deny("Tool result contains a secret-looking value. Stopping before it reaches the model.")
    return allow()


def _norm_kind(event):
    kind = (event.get("event") or event.get("eventType") or event.get("hookType")
            or event.get("type") or event.get("hookEventType") or "")
    kind = str(kind).replace("-", "_")
    # camelCase -> snake_case (beforeToolCall -> before_tool_call)
    kind = re.sub(r"(?<!^)(?=[A-Z])", "_", kind).lower()
    return kind


def _ctx_of(event):
    ctx = event.get("context") or event.get("detail") or event.get("payload") or {}
    if not ctx:
        ctx = {k: v for k, v in event.items() if k not in ("event", "eventType", "hookType", "type")}
    # tolerate nested toolUse blocks: {"toolUse": {"name", "input"}}
    tu = ctx.get("toolUse") if isinstance(ctx, dict) else None
    if isinstance(tu, dict):
        ctx.setdefault("toolName", tu.get("name", ""))
        ctx.setdefault("toolInput", tu.get("input"))
    ctx.setdefault("toolName", ctx.get("name", "") if isinstance(ctx.get("name"), str) else "")
    return ctx


def lambda_handler(event, _context):
    if os.environ.get("LOG_RAW_EVENTS", "1") == "1":
        print(json.dumps({"raw_hook_event": json.dumps(event, default=str)[:4000]}))
    kind = _norm_kind(event)
    ctx = _ctx_of(event)
    if kind == "before_invocation":
        result = check_invocation(ctx)
    elif kind == "before_tool_call":
        result = check_tool_call(ctx)
    elif kind == "after_tool_call":
        result = check_tool_result(ctx)
    else:
        result = allow()
    # Audit line, searchable in CloudWatch Logs Insights.
    print(json.dumps({"audit": "hook", "event": kind, "session": event.get("sessionId"),
                      "tool": ctx.get("toolName"), "decision": result["decision"], "reason": result["reason"]}))
    return result
