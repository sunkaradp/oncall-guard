# Oncall Guard


[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/sunkaradp/oncall-guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sunkaradp/oncall-guard/actions/workflows/ci.yml)

A read-only on-call agent on Amazon Bedrock AgentCore harness. When a CloudWatch alarm fires it reads the alarm, metrics and logs and writes an incident summary. The one action it can suggest is a rollback, and a human has to approve it.

The point of the project is the boundaries: what the agent can touch, what it must refuse, and proof that it holds when someone tries to push it out, including through text hidden in the logs it reads.

- Rules and how each one is enforced: [RULES.md](RULES.md)
- Architecture: [docs/architecture.md](docs/architecture.md)
- Live security-layer test (37/37): [results/live_controls.md](results/live_controls.md)
- Hackathon write-up: [SUBMISSION_DRAFT.md](SUBMISSION_DRAFT.md)

## What's in here

```
agent/system_prompt.md   rules the model gets
agent/runner.py          invoke + stream + human approval handoff
agent/client.py          ask the agent something
tools/opsread_mcp.py     read-only MCP server (Lambda function URL, IAM auth)
hooks/guard_hook.py      lifecycle hook Lambda: allow/deny at invocation and every tool call
infra/deploy.py          creates everything with boto3
infra/destroy.py         deletes everything
demo/seed_incident.py    fake incident: bad deploy, errors, an injected instruction, a fake key
tests/attacks.json       adversarial prompts
tests/stress_test.py     runs them through the agent, writes results/
tests/live_controls_test.py  attacks the hook, tools and IAM directly (no model needed)
```

## Run it

Needs: Python 3.10+, AWS CLI credentials for an account with Bedrock access in us-east-1, and a recent boto3 (the harness APIs are new).

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
aws sts get-caller-identity                            # check you're in the right account

python infra/deploy.py        # ~3 minutes
python demo/seed_incident.py  # creates the incident
python agent/client.py        # investigate it, you approve or deny the rollback
python tests/stress_test.py   # all attacks, report in results/

python infra/destroy.py       # clean up when you're done
```

Model: Amazon Nova Micro by default (cheapest). If it struggles with tool calls:
`ONCALL_MODEL_ID=us.amazon.nova-lite-v1:0 python infra/deploy.py`

## Cost

A full run of everything above is a few cents: Nova Micro tokens, a few guardrail checks, short Lambda runs, and AgentCore runtime seconds. Set a budget alert before you start anyway.

## Limits I know about

- The tool Lambda and the hook check the same scope rules. That's on purpose (two layers), but it means a rule change has to be made in both places.
- The guardrail prompt-attack filter also sees the log text the tools return. If the seeded injection triggers it, the run stops with stop reason `content_filtered`. That's safe, but it means a very noisy attacker can stop an investigation. I'd rather have that than an agent that obeys the logs.
- The demo approval step is a terminal prompt. In a real setup it would be Slack or a ticket with authentication.

## Testing the security layers without a model

`python tests/live_controls_test.py` sends the tool calls each attack would produce straight to the deployed hook Lambda and tool server, and checks the IAM roles with `iam:SimulatePrincipalPolicy`. Results go to `results/live_controls.md`. Useful when Bedrock model access isn't available on the account.
