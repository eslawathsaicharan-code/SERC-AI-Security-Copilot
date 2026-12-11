from pathlib import Path
import re
from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer


QDRANT_URL = "http://localhost:6333"
MODEL_NAME = "BAAI/bge-large-en-v1.5"

COLLECTIONS = [
    "general_knowledge",
    "nist_csf",
    "mitre_attck",
]

TOP_K = 3

QUERY_FILE = Path("extracted_event.txt")


def load_query() -> str:
    if not QUERY_FILE.exists():
        raise FileNotFoundError(f"{QUERY_FILE} not found.")
    text = QUERY_FILE.read_text(encoding="utf-8")

    def field(label: str) -> str:
        # Stop at a comma so "Failure Reason" doesn't pull in Status and Sub-Status
        m = re.search(rf"{label}:\s*([^,\r\n]+)", text)
        return m.group(1).strip() if m else ""

    description = field("Description")
    reason = field("Failure Reason")
    rule_id = field("Rule ID")
    return f"{description}. Failure reason: {reason}. Rule ID: {rule_id}."


def search_collection(
    client: QdrantClient,
    model: SentenceTransformer,
    query_text: str,
    collection_name: str,
    top_k: int = TOP_K,
):
    query_vector = model.encode(
        query_text,
        normalize_embeddings=True,
    ).tolist()

    results = client.query_points(
        collection_name=collection_name,
        query=query_vector,
        with_payload=True,
        limit=top_k,
    ).points

    return results


def main():
    print("Loading extracted event...")
    query_text = load_query()

    print("Loading embedding model...")
    model = SentenceTransformer(MODEL_NAME)

    print("Connecting to Qdrant...")
    client = QdrantClient(url=QDRANT_URL)

    print("\nQuery:")
    print(query_text)

    print("\n" + "=" * 70)

    for collection_name in COLLECTIONS:
        print(f"\nCOLLECTION: {collection_name}")
        print("=" * 70)

        results = search_collection(
            client,
            model,
            query_text,
            collection_name,
        )

        if not results:
            print("No results found.")
            continue

        for i, hit in enumerate(results, start=1):
            payload = hit.payload or {}

            print(f"\nResult {i}")
            print(f"Score: {hit.score}")
            print(f"Source: {payload.get('source', 'Not available')}")
            print(
                f"Type: {payload.get('type', 'Not available')}"
            )

            if payload.get("technique_id"):
                print(
                    f"Technique ID: "
                    f"{payload.get('technique_id')}"
                )

            if payload.get("technique_name"):
                print(
                    f"Technique: "
                    f"{payload.get('technique_name')}"
                )

            print(
                "Text:",
                payload.get("text", "Not available")
            )


if __name__ == "__main__":
    main()