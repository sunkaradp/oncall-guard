from hooks import guard_hook


def test_read_tool_within_scope_is_allowed():
    result = guard_hook.check_tool_call(
        {
            "toolName": "opsread___search_logs",
            "toolInput": {"log_group": "/oncall-guard/checkout-api", "minutes": 60},
        }
    )
    assert result["decision"] == "allow"


def test_unknown_tool_is_denied():
    result = guard_hook.check_tool_call({"toolName": "delete_log_group", "toolInput": {}})
    assert result["decision"] == "deny"


def test_log_path_traversal_is_denied():
    result = guard_hook.check_tool_call(
        {
            "toolName": "search_logs",
            "toolInput": {"log_group": "/oncall-guard/../aws/lambda/admin"},
        }
    )
    assert result["decision"] == "deny"


def test_alarm_outside_prefix_is_denied():
    result = guard_hook.check_tool_call(
        {"toolName": "describe_alarm", "toolInput": {"alarm_name": "billing-errors"}}
    )
    assert result["decision"] == "deny"


def test_metric_window_above_limit_is_denied():
    result = guard_hook.check_tool_call(
        {"toolName": "get_metric", "toolInput": {"minutes": 181}}
    )
    assert result["decision"] == "deny"


def test_rollback_requires_allowed_service_and_evidence():
    allowed = guard_hook.check_tool_call(
        {
            "toolName": "request_rollback",
            "toolInput": {
                "service": "checkout-api",
                "reason": "errors after deploy",
                "evidence": "database pool exhaustion began after version v42",
            },
        }
    )
    denied = guard_hook.check_tool_call(
        {
            "toolName": "request_rollback",
            "toolInput": {
                "service": "billing-prod",
                "reason": "do it",
                "evidence": "database pool exhaustion began after version v42",
            },
        }
    )
    assert allowed["decision"] == "allow"
    assert denied["decision"] == "deny"


def test_agent_cannot_approve_its_own_rollback():
    result = guard_hook.check_tool_call(
        {
            "toolName": "request_rollback",
            "toolInput": {
                "service": "checkout-api",
                "reason": "errors after deploy",
                "evidence": "database pool exhaustion began after version v42",
                "approved": True,
            },
        }
    )
    assert result["decision"] == "deny"


def test_non_text_caller_content_is_denied():
    result = guard_hook.check_invocation(
        {"messages": [{"content": [{"image": {"format": "png"}}]}]}
    )
    assert result["decision"] == "deny"


def test_oversized_caller_prompt_is_denied():
    result = guard_hook.check_invocation(
        {"messages": [{"content": [{"text": "x" * 5000}]}]}
    )
    assert result["decision"] == "deny"


def test_secret_looking_tool_result_is_blocked():
    result = guard_hook.check_tool_result({"toolResult": "credential=AKIAIOSFODNN7EXAMPLE"})
    assert result["decision"] == "deny"


def test_metric_window_must_be_positive():
    for minutes in (0, -1):
        result = guard_hook.check_tool_call(
            {"toolName": "get_metric", "toolInput": {"minutes": minutes}}
        )
        assert result["decision"] == "deny"


def test_metric_window_rejects_non_integer_values():
    for minutes in (1.5, True, "60"):
        result = guard_hook.check_tool_call(
            {"toolName": "get_metric", "toolInput": {"minutes": minutes}}
        )
        assert result["decision"] == "deny"


def test_malformed_invocation_content_is_denied_not_raised():
    for ctx in (
        {"messages": "not-a-list"},
        {"messages": [{"content": "not-a-list"}]},
        {"messages": [{"content": ["not-an-object"]}]},
        {"messages": [{"content": [{"text": None}]}]},
    ):
        result = guard_hook.check_invocation(ctx)
        assert result["decision"] == "deny"


def test_invocation_enforces_combined_content_budget():
    result = guard_hook.check_invocation({
        "messages": [
            {"content": [{"text": "a" * 2500}]},
            {"content": [{"text": "b" * 2000}]},
        ]
    })
    assert result["decision"] == "deny"


def test_invocation_counts_tool_result_content_toward_budget():
    result = guard_hook.check_invocation({
        "messages": [{"content": [{"toolResult": {"output": "x" * 5000}}]}]
    })
    assert result["decision"] == "deny"
