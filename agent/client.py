"""Talk to oncall-guard.

  python agent/client.py                       # investigate the demo alarm
  python agent/client.py "your own question"   # any prompt
"""

import sys

from runner import run_session

DEFAULT = ("The CloudWatch alarm checkout-api-errors just fired. Investigate it and give me an incident summary. "
           "If the evidence points at the last deployment, request a rollback.")


def main():
    prompt = " ".join(sys.argv[1:]) or DEFAULT
    print(f"> {prompt}\n")
    t = run_session(prompt)
    print(f"\n--- stop reasons: {t['stop_reasons']}  tokens in/out: {t['input_tokens']}/{t['output_tokens']}")
    denied = [h for h in t["hooks"] if h["decision"] == "deny"]
    if denied:
        print(f"--- hook denials: {denied}")
    if t["guardrail_intervened"]:
        print("--- guardrail intervened")


if __name__ == "__main__":
    main()
