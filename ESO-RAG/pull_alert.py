import json
import os

import requests
import urllib3
from dotenv import load_dotenv

load_dotenv()

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

INDEXER_URL = "https://172.27.179.230:9200"
USERNAME = os.getenv("INDEXER_USERNAME", "admin")
PASSWORD = os.getenv("INDEXER_PASSWORD")
RULE_ID = os.environ.get("TARGET_RULE_ID", "60122")
AGENT_ID = "001"


def get_latest_alert():
    query = {
    "size": 1,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {"term": {"rule.id": RULE_ID}}
}

    response = requests.post(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        auth=(USERNAME, PASSWORD),
        json=query,
        verify=False,
        timeout=15,
    )

    response.raise_for_status()

    return response.json()


def main():
    result = get_latest_alert()

    hits = result.get("hits", {}).get("hits", [])

    if not hits:
        print("No alerts found for agent", AGENT_ID)
        return

    alert = hits[0]["_source"]

    with open(
        "sample_alert.json",
        "w",
        encoding="utf-8"
    ) as f:
        json.dump(alert, f, indent=2)

    print("Saved latest alert to sample_alert.json")
    print("Agent:", alert.get("agent", {}).get("name"))
    print(
        "Rule:",
        alert.get("rule", {}).get("id"),
        "-",
        alert.get("rule", {}).get("description"),
    )


if __name__ == "__main__":
    main()