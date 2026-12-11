import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from serc_app.retriever import COLLECTIONS, search_collection

QUERIES = [
    (
        "Q1",
        "A Wazuh agent disconnected and security monitoring became unavailable. "
        "Investigate the disconnection and restore monitoring visibility."
    ),
    (
        "Q2",
        "Security monitoring tools or agents stopped, disabled security services, "
        "defense evasion, and loss of defensive visibility."
    ),
    (
        "Q3",
        "Incident response guidance for triage, containment, eradication, "
        "and recovery after a cybersecurity incident."
    ),
    (
        "Q4",
        "A Linux user executed sudo to root. Investigate privilege escalation "
        "and sudo activity."
    ),
    (
        "Q5",
        "A successful login used a valid account. Investigate account misuse "
        "and possible unauthorized access."
    ),
]

output = ROOT / "evaluation" / "retrieval_judgement_pool.csv"
rows = []

for query_id, query_text in QUERIES:
    for collection in COLLECTIONS:
        results = search_collection(query_text, collection, top_k=5)

        for rank, result in enumerate(results, start=1):
            payload = result.payload or {}
            rows.append({
                "query_id": query_id,
                "query_text": query_text,
                "collection": collection,
                "rank": rank,
                "similarity_score": round(float(result.score), 4),
                "point_id": str(result.id),
                "source": payload.get("source", ""),
                "type": payload.get("type", ""),
                "technique_id": payload.get("technique_id", ""),
                "technique_name": payload.get("technique_name", ""),
                "text": " ".join(str(payload.get("text", "")).split()),
                "relevant": "",
            })

columns = [
    "query_id", "query_text", "collection", "rank",
    "similarity_score", "point_id", "source", "type",
    "technique_id", "technique_name", "text", "relevant",
]

with output.open("w", newline="", encoding="utf-8-sig") as file:
    writer = csv.DictWriter(file, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)

print(f"Queries: {len(QUERIES)}")
print(f"Collections: {len(COLLECTIONS)}")
print(f"Candidate results exported: {len(rows)}")
print(f"Saved to: {output}")
print("The relevant column is intentionally blank for manual review.")
