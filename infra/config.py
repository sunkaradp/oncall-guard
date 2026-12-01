"""Shared settings. Change REGION or MODEL_ID here if needed."""

import json
import os
from pathlib import Path

REGION = os.environ.get("AWS_REGION", "us-east-1")
PREFIX = "oncall-guard"
HARNESS_NAME = "oncallguard"

# Cheapest option that supports tool use. Switch to us.amazon.nova-lite-v1:0
# if Micro struggles with tool calls (still very cheap).
MODEL_ID = os.environ.get("ONCALL_MODEL_ID", "us.amazon.nova-micro-v1:0")

LOG_GROUP = "/oncall-guard/checkout-api"
ALARM_NAME = "checkout-api-errors"
METRIC_NAMESPACE = "OncallGuard/Demo"
SERVICE = "checkout-api"

ROOT = Path(__file__).resolve().parent.parent
OUTPUTS = ROOT / "infra" / "outputs.json"


def load_outputs() -> dict:
    if not OUTPUTS.exists():
        raise SystemExit("infra/outputs.json not found. Run: python infra/deploy.py")
    return json.loads(OUTPUTS.read_text())


def save_outputs(data: dict) -> None:
    OUTPUTS.write_text(json.dumps(data, indent=2))
