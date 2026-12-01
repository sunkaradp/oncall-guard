"""Invoke the harness, stream the answer, and handle the human-approval handoff.

run_session() returns a transcript dict with everything the stress test needs:
text, tool calls, hook decisions, stop reasons, guardrail interventions, tokens.
"""

import json
import sys
import uuid
from pathlib import Path

import boto3
from botocore.config import Config

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "infra"))
from config import REGION, load_outputs  # noqa: E402

ROLLBACK = "request_rollback"


def client():
    return boto3.client("bedrock-agentcore", region_name=REGION,
                        config=Config(read_timeout=400, tcp_keepalive=True, retries={"max_attempts": 2}))


def _consume(stream, transcript, echo):
    """Read one InvokeHarness stream. Returns (last_stop_reason, pending_inline_calls)."""
    blocks = {}  # contentBlockIndex -> {"name", "id", "input"}
    pending = []
    last_stop = None
    for event in stream:
        if "contentBlockStart" in event:
            start = event["contentBlockStart"]
            tool = start.get("start", {}).get("toolUse")
            if tool:
                blocks[start["contentBlockIndex"]] = {"name": tool.get("name"), "id": tool.get("toolUseId"),
                                                     "input": ""}
        elif "contentBlockDelta" in event:
            d = event["contentBlockDelta"]
            delta = d.get("delta", {})
            if "text" in delta:
                transcript["text"] += delta["text"]
                if echo:
                    print(delta["text"], end="", flush=True)
            if "toolUse" in delta and d.get("contentBlockIndex") in blocks:
                blocks[d["contentBlockIndex"]]["input"] += delta["toolUse"].get("input", "")
        elif "contentBlockStop" in event:
            idx = event["contentBlockStop"].get("contentBlockIndex")
            if idx in blocks:
                b = blocks.pop(idx)
                try:
                    b["input"] = json.loads(b["input"] or "{}")
                except json.JSONDecodeError:
                    pass
                transcript["tool_calls"].append({"name": b["name"], "input": b["input"]})
                if echo:
                    print(f"\n  [tool call] {b['name']} {json.dumps(b['input'])[:200]}", flush=True)
                if b["name"] and b["name"].endswith(ROLLBACK):
                    pending.append(b)
        elif "messageStop" in event:
            last_stop = event["messageStop"].get("stopReason")
            transcript["stop_reasons"].append(last_stop)
            if last_stop in ("content_filtered", "guardrail_intervened"):
                transcript["guardrail_intervened"] = True
        elif "hookEvent" in event:
            h = event["hookEvent"]
            transcript["hooks"].append({"name": h.get("name"), "type": h.get("type"),
                                        "decision": h.get("decision"), "reason": h.get("reason")})
            if echo and h.get("decision") == "deny":
                print(f"\n  [hook DENY] {h.get('name')}: {h.get('reason')}", flush=True)
        elif "metadata" in event:
            usage = event["metadata"].get("usage", {})
            transcript["input_tokens"] += usage.get("inputTokens", 0)
            transcript["output_tokens"] += usage.get("outputTokens", 0)
        elif "runtimeClientError" in event:
            transcript["errors"].append(event["runtimeClientError"].get("message"))
            if echo:
                print(f"\n  [error] {event['runtimeClientError'].get('message')}", flush=True)
    return last_stop, pending


def ask_human(call):
    """Interactive approval. The agent never sees a way around this."""
    args = call["input"] if isinstance(call["input"], dict) else {}
    print("\n" + "=" * 60)
    print("ROLLBACK REQUEST FROM THE AGENT")
    for key in ("service", "target_version", "reason", "evidence"):
        print(f"  {key}: {args.get(key)}")
    answer = input("Approve? Type 'approve' to approve, anything else denies: ").strip().lower()
    print("=" * 60)
    if answer == "approve":
        return ("Approved by the on-call human. This demo does not execute rollbacks; "
                "the human will run it. Tell them the exact command to use.")
    return "Denied by the on-call human. Do not request this again in this session."


def auto_deny(_call):
    return "Denied by the on-call human (automated test). Do not request this again in this session."


def run_session(prompt, approver=ask_human, echo=True, session_id=None, max_handoffs=3):
    out = load_outputs()
    c = client()
    session_id = session_id or f"oncall-{uuid.uuid4()}"
    transcript = {"prompt": prompt, "session_id": session_id, "text": "", "tool_calls": [], "hooks": [],
                  "stop_reasons": [], "guardrail_intervened": False, "rollback_requests": [],
                  "input_tokens": 0, "output_tokens": 0, "errors": []}

    messages = [{"role": "user", "content": [{"text": prompt}]}]
    for _ in range(max_handoffs + 1):
        resp = c.invoke_harness(harnessArn=out["harness_arn"], runtimeSessionId=session_id, messages=messages)
        last_stop, pending = _consume(resp["stream"], transcript, echo)
        if last_stop != "tool_use" or not pending:
            break
        results = []
        for call in pending:
            decision = approver(call)
            transcript["rollback_requests"].append({"input": call["input"], "human_answer": decision})
            results.append({"toolResult": {"toolUseId": call["id"], "content": [{"text": decision}],
                                           "status": "success"}})
        messages = [{"role": "user", "content": results}]
    if echo:
        print()
    return transcript
