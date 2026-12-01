"""Delete everything deploy.py created. Run: python infra/destroy.py"""

import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import ALARM_NAME, LOG_GROUP, OUTPUTS, PREFIX, REGION, load_outputs  # noqa: E402

session = boto3.Session(region_name=REGION)
iam = session.client("iam")
lam = session.client("lambda")
logs = session.client("logs")
cw = session.client("cloudwatch")
bedrock = session.client("bedrock")
agentcore = session.client("bedrock-agentcore-control")


def quiet(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ClientError as exc:
        print(f"   skip: {exc.response['Error']['Code']}")


def main():
    out = load_outputs()

    print("==> harness")
    quiet(agentcore.delete_harness, harnessId=out["harness_id"])
    time.sleep(10)

    print("==> lambdas")
    for fn in (out["tools_function"], out["hook_function"]):
        quiet(lam.delete_function_url_config, FunctionName=fn)
        quiet(lam.delete_function, FunctionName=fn)
        quiet(logs.delete_log_group, logGroupName=f"/aws/lambda/{fn}")

    print("==> roles")
    for role in out["roles"]:
        quiet(iam.delete_role_policy, RoleName=role, PolicyName=f"{role}-policy")
        quiet(iam.delete_role, RoleName=role)

    print("==> guardrail")
    quiet(bedrock.delete_guardrail, guardrailIdentifier=out["guardrail_id"])

    print("==> demo resources")
    quiet(cw.delete_alarms, AlarmNames=[ALARM_NAME])
    quiet(logs.delete_log_group, logGroupName=LOG_GROUP)

    OUTPUTS.unlink(missing_ok=True)
    print(f"\nDone. Check the AgentCore console for leftover '{PREFIX}' runtime log groups if you want them gone too.")


if __name__ == "__main__":
    main()
