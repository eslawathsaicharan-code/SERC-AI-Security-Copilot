from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer


QUERY = """
Wazuh agent disconnected.
Security monitoring agent became unavailable.
Loss of security monitoring visibility.
Defense evasion.
Disable or modify security tools.
Incident response for disruption of security monitoring.
"""

MODEL_NAME = "BAAI/bge-large-en-v1.5"

client = QdrantClient(url="http://localhost:6333")
model = SentenceTransformer(MODEL_NAME)

query_vector = model.encode(
    QUERY,
    normalize_embeddings=True,
).tolist()


for collection_name in [
    "general_knowledge",
    "nist_csf",
    "mitre_attck",
]:
    print("\n" + "=" * 70)
    print(collection_name.upper())
    print("=" * 70)

    results = client.query_points(
        collection_name=collection_name,
        query=query_vector,
        with_payload=True,
        limit=3,
    ).points

    for i, result in enumerate(results, 1):
        payload = result.payload or {}

        print(f"\nResult {i}")
        print(f"Score: {result.score}")
        print(f"Source: {payload.get('source')}")
        print(f"Type: {payload.get('type')}")
        print(f"Technique ID: {payload.get('technique_id')}")
        print(f"Technique: {payload.get('technique_name')}")
        print(
            "Text:",
            payload.get("text", "")[:1000]
        )