# Security Policy

## Project status

Oncall Guard is a prototype for bounded, read-only incident investigation with a human approval handoff. It is not a production-ready autonomous operations service and has no production security SLA.

## Reporting a vulnerability

Do not publish suspected vulnerabilities, exploit details, credentials or sensitive incident data in public issues.

Use GitHub's private vulnerability reporting flow in the repository Security tab when enabled. Otherwise, contact the maintainer privately through the GitHub profile: https://github.com/sunkaradp

Include the affected commit, impact and a minimal reproduction using the supplied synthetic incident. Do not test against accounts, workloads or data that you do not own.

## Safe operation

- Use a disposable AWS account or isolated test environment. Do not point the prototype at production CloudWatch logs, workloads or IAM roles.
- Review the permissions created by `infra/deploy.py` before deployment. Use least privilege and a dedicated test identity.
- Treat `infra/destroy.py` as a destructive operation. Verify the AWS account and resources it will remove before running it.
- Never commit AWS credentials, access tokens, private keys, real incident logs or customer data.
- Keep the read-only tool boundary and human approval requirement intact. Do not add direct execution of arbitrary shell commands or unrestricted infrastructure mutations.
- Test prompt-injection handling with synthetic log content. Treat all log and alert text as untrusted input.
- The documented security tests are evidence for the tested cases only; they are not a certification or guarantee that every attack is blocked.
