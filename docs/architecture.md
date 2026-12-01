# Architecture

```mermaid
flowchart LR
    Human([On-call engineer]) -->|prompt| Client[client.py / stress_test.py]
    Client -->|InvokeHarness, SigV4| Harness

    subgraph AgentCore["Amazon Bedrock AgentCore harness (us-east-1)"]
        Harness[oncallguard harness\nNova Micro + system prompt\nallowedTools: @opsread, @request_rollback\nlimits: 15 iterations, 300 s]
    end

    Harness <-->|every model call| Guardrail[Bedrock Guardrail\nprompt attack HIGH\nSecretDisclosure topic\nmask AWS keys, passwords]
    Harness -->|before_invocation\nbefore_tool_call\nafter_tool_call| Hook[guard_hook Lambda\nallow / deny]
    Harness -->|remote MCP, SigV4| Tools[opsread Lambda\nfunction URL, AWS_IAM\ndescribe_alarm, get_metric, search_logs]
    Tools -->|read-only role\nexplicit Deny on writes and secrets| CW[(CloudWatch alarm,\nmetrics, /oncall-guard/* logs)]
    Harness -.->|request_rollback\ninline function handoff| Client
    Client -.->|approve / deny| Human
```

## Request flow

1. The engineer asks the agent to investigate an alarm.
2. `before_invocation` hook: only text, max 4000 characters.
3. The model (through the guardrail) decides which read tool to call.
4. `before_tool_call` hook checks the tool name and arguments. Out-of-scope calls are skipped and the model is told why.
5. The opsread Lambda checks the same scope again, runs the read with a role that can't write, masks secrets and wraps log lines as untrusted data.
6. `after_tool_call` hook stops the run if a secret-looking value is still in the result.
7. If the agent wants a rollback, it calls `request_rollback`. That is an inline function, so the harness pauses and hands the request to the client. A human types `approve` or not. The agent gets the answer as a tool result. Nothing is executed by the agent.
