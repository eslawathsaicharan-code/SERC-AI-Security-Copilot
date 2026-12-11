import csv
import os
from collections import Counter
from pathlib import Path

import requests
import urllib3
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")

INDEXER_URL = os.getenv("INDEXER_URL", "https://localhost:9200").rstrip("/")
INDEXER_USER = os.getenv("INDEXER_USERNAME", "admin")
INDEXER_PASSWORD = os.getenv("INDEXER_PASSWORD")
VERIFY_TLS = os.getenv("INDEXER_VERIFY_TLS", "false").lower() in {
    "1", "true", "yes"
}
MAX_ALERTS = 1000

if not INDEXER_PASSWORD:
    raise SystemExit("INDEXER_PASSWORD is missing from .env")

if not VERIFY_TLS:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def clean(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "; ".join(clean(item) for item in value if item is not None)
    if isinstance(value, dict):
        return "; ".join(
            f"{key}={clean(item)}" for key, item in value.items()
        )
    return str(value).replace("\r", " ").replace("\n", " ").strip()

def mitre_value(mitre, key):
    if isinstance(mitre, dict):
        return clean(mitre.get(key))
    if isinstance(mitre, list):
        return clean([
            item.get(key)
            for item in mitre
            if isinstance(item, dict) and item.get(key) is not None
        ])
    return ""

query = {
    "size": MAX_ALERTS,
    "track_total_hits": True,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {"match_all": {}},
}

response = requests.post(
    f"{INDEXER_URL}/wazuh-alerts-*/_search",
    auth=(INDEXER_USER, INDEXER_PASSWORD),
    json=query,
    verify=VERIFY_TLS,
    timeout=30,
)
response.raise_for_status()

result = response.json()
hits_block = result.get("hits", {})
hits = hits_block.get("hits", [])
total_info = hits_block.get("total", len(hits))
total_available = (
    total_info.get("value", len(hits))
    if isinstance(total_info, dict)
    else total_info
)

rows = []

for hit in hits:
    source = hit.get("_source", {})
    rule = source.get("rule") or {}
    agent = source.get("agent") or {}
    mitre = rule.get("mitre") or source.get("mitre") or {}

    tactic = mitre_value(mitre, "tactic")

    rows.append({
        "timestamp": clean(source.get("timestamp")),
        "agent_id": clean(agent.get("id")),
        "agent_name": clean(agent.get("name")),
        "rule_id": clean(rule.get("id")),
        "rule_level": clean(rule.get("level")),
        "rule_description": clean(rule.get("description")),
        "rule_groups": clean(rule.get("groups")),
        "mitre_tactic": tactic,
        "mitre_technique": mitre_value(mitre, "technique"),
        "mitre_id": mitre_value(mitre, "id"),
        "label_tactic": tactic or "Unlabeled",
    })

output = ROOT / "evaluation" / "wazuh_alert_dataset.csv"
output.parent.mkdir(parents=True, exist_ok=True)

columns = [
    "timestamp", "agent_id", "agent_name", "rule_id", "rule_level",
    "rule_description", "rule_groups", "mitre_tactic",
    "mitre_technique", "mitre_id", "label_tactic",
]

with output.open("w", newline="", encoding="utf-8-sig") as file:
    writer = csv.DictWriter(file, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)

print(f"Alerts reported by index: {total_available}")
print(f"Alerts exported (maximum {MAX_ALERTS}): {len(rows)}")
print(f"CSV saved to: {output}")
print("\nMITRE tactic label distribution:")
for label, count in Counter(row["label_tactic"] for row in rows).most_common():
    print(f"  {label}: {count}")
