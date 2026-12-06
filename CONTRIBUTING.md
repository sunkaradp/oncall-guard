# Contributing to Oncall Guard

Contributions are welcome, especially improvements to policy boundaries, test coverage, reproducibility and documentation.

## Before opening a change

- Read [README.md](README.md), [RULES.md](RULES.md) and [SECURITY.md](SECURITY.md).
- Open an issue before a substantial design or behavior change.
- Use the supplied synthetic incident and adversarial prompts. Do not use production logs, customer data or credentials.
- Keep the read-only investigation boundary and explicit human approval handoff intact.

## Local checks

Use Python 3.10 or newer and an isolated AWS test account only when running the deployed AgentCore harness.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m compileall -q agent hooks infra tools tests
python -m pytest -q tests/test_*.py
```

The deterministic tests should be runnable without deploying cloud infrastructure. Live control tests and the AgentCore demo require AWS resources and may incur charges; review the deployment and cleanup scripts before using them.

## Pull request expectations

- Explain the threat or operational problem being addressed.
- Add regression tests for policy decisions and adversarial inputs.
- Keep tool allowlists, resource scope, time-window limits and log redaction explicit.
- Treat all alert and log content as untrusted data.
- Never add arbitrary shell execution or unattended infrastructure mutation.
- Document what was tested and what remains unverified.
- Review the full diff for credentials, generated files and unrelated changes.

## Security evidence

A passing test suite is not a security certification. Report exact test scope and limitations; do not generalize a finite test result into a claim that all attacks are blocked.
