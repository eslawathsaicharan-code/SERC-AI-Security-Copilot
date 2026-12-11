import sys
from pathlib import Path

# Add the project root so Python can find serc_app.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from serc_app.retriever import COLLECTIONS, search_collection

query = (
    "Wazuh agent disconnected. The security monitoring agent became "
    "unavailable, causing loss of monitoring visibility. Investigate "
    "the disconnection and identify incident response guidance, "
    "relevant MITRE ATT&CK context, and recovery recommendations."
)

for collection in COLLECTIONS:
    print("\n" + "=" * 90)
    print(f"COLLECTION: {collection}")
    print("=" * 90)

    results = search_collection(query, collection, top_k=3)

    if not results:
        print("No results returned.")
        continue

    for rank, result in enumerate(results, start=1):
        payload = result.payload or {}
        text = " ".join(str(payload.get("text", "")).split())

        print(f"\nRank: {rank} | Score: {result.score:.4f}")
        print(f"Point ID: {result.id}")
        print(f"Source: {payload.get('source', 'Not available')}")
        print(f"Type: {payload.get('type', 'Not available')}")
        print(f"Technique ID: {payload.get('technique_id', 'Not available')}")
        print(f"Technique: {payload.get('technique_name', 'Not available')}")
        print(f"Text: {text[:450]}{'...' if len(text) > 450 else ''}")
