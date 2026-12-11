import json
import os
from pathlib import Path

from dotenv import load_dotenv
from groq import Groq

import re

def apply_mitre_from_alert(alert, text):
    mitre = alert.get("rule", {}).get("mitre", {})
    tactics = mitre.get("tactic", [])
    techniques = mitre.get("technique", [])
    ids = mitre.get("id", [])

    tactic_text = ", ".join(tactics) if tactics else "Not available"
    technique_text = (
        ", ".join(f"{name} ({tid})" for name, tid in zip(techniques, ids))
        if techniques else "Not available"
    )


    text = re.sub(r"MITRE Tactic:.*", lambda m: f"MITRE Tactic: {tactic_text}", text)
    text = re.sub(r"MITRE Technique:.*", lambda m: f"MITRE Technique: {technique_text}", text)
    return text

FAILURE_CODES = {
    "%%2313": "Unknown user name or bad password",
}

load_dotenv()

MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

client = Groq()

ALERT_FILE = Path("sample_alert.json")
OUTPUT_FILE = Path("extracted_event.txt")


SYSTEM_PROMPT = """
You are a cybersecurity alert analyst.

Analyze the supplied Wazuh alert JSON.

Use ONLY information explicitly present in the JSON.
Do not invent, guess, or infer:
- MITRE techniques
- MITRE IDs
- compliance frameworks
- severity
- attack behavior
- event details

If information is missing, write exactly:
Not available

Return the result in exactly this format:

Extracted Problem:

Description: <main issue>

Alert Level: <rule level or Not available>

Rule ID: <rule ID or Not available>

MITRE Tactic: <tactic or Not available>

MITRE Technique: <technique name and ID or Not available>

Compliance Concerns: <frameworks/tags or Not available>

Agent: <agent name and ID or Not available>

Timestamp: <timestamp or Not available>

Log Details: <one short line with only these fields if present: logon type, target account name, failure reason, status and sub-status codes, caller process name, source IP address. Do not copy the full message. Use Not available for any missing field. Write file paths with single backslashes. If failure reason is %%2313, write "Unknown user name or bad password".>

Keep the result concise and faithful to the JSON.
"""


def extract_event_info(alert: dict) -> str:
    alert_json = json.dumps(
        alert,
        indent=2,
        ensure_ascii=False
    )

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {
                "role": "system",
                "content": SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": (
                    "Analyze this Wazuh alert JSON:\n\n"
                    + alert_json
                )
            }
        ],
        temperature=0.1,
        max_tokens=1200,
    )

    return response.choices[0].message.content


def main():
    if not ALERT_FILE.exists():
        raise FileNotFoundError(
            f"{ALERT_FILE} not found."
        )

    with ALERT_FILE.open(
        "r",
        encoding="utf-8"
    ) as f:
        alert = json.load(f)

        extracted = extract_event_info(alert)

    for code, meaning in FAILURE_CODES.items():
        extracted = extracted.replace(code, meaning)

    extracted = apply_mitre_from_alert(alert, extracted)

    print("\n" + extracted)

    OUTPUT_FILE.write_text(
        extracted,
        encoding="utf-8"
    )

    print(
        f"\nSaved to {OUTPUT_FILE}"
    )


if __name__ == "__main__":
    main()