import json
import uuid
from pathlib import Path

from qdrant_client import QdrantClient
from qdrant_client.models import PointStruct
from sentence_transformers import SentenceTransformer


QDRANT_URL = "http://localhost:6333"
COLLECTION_NAME = "mitre_attck"
MODEL_NAME = "BAAI/bge-large-en-v1.5"
BATCH_SIZE = 16

PROJECT_ROOT = Path(__file__).resolve().parent
MITRE_PATH = (
    PROJECT_ROOT
    / "knowledge_base"
    / "mitre_attck"
    / "enterprise-attack.json"
)


def get_existing_technique_ids(client):
    existing_ids = set()
    offset = None

    while True:
        records, offset = client.scroll(
            collection_name=COLLECTION_NAME,
            limit=100,
            offset=offset,
            with_payload=True,
            with_vectors=False,
        )

        for record in records:
            payload = record.payload or {}
            technique_id = payload.get("technique_id")

            if technique_id:
                existing_ids.add(technique_id)

        if offset is None:
            break

    return existing_ids


def load_mitre_techniques():
    with MITRE_PATH.open("r", encoding="utf-8") as f:
        data = json.load(f)

    techniques = []

    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        name = obj.get("name", "").strip()
        description = obj.get("description", "").strip()

        if not name or not description:
            continue

        technique_id = ""

        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id", "")
                break

        if not technique_id:
            continue

        text = (
            f"Technique: {name}\n"
            f"Technique ID: {technique_id}\n"
            f"Description: {description}"
        )

        techniques.append(
            {
                "text": text,
                "source": "enterprise-attack.json",
                "type": "mitre_attack_pattern",
                "technique_id": technique_id,
                "technique_name": name,
            }
        )

    return techniques


def main():
    print("Connecting to Qdrant...")
    client = QdrantClient(url=QDRANT_URL)

    print("Checking existing MITRE points...")
    existing_ids = get_existing_technique_ids(client)

    print(f"Existing MITRE technique IDs: {len(existing_ids)}")

    print("Reading MITRE ATT&CK JSON...")
    techniques = load_mitre_techniques()

    print(f"Total MITRE techniques available: {len(techniques)}")

    remaining = [
        technique
        for technique in techniques
        if technique["technique_id"] not in existing_ids
    ]

    print(f"Remaining techniques to upload: {len(remaining)}")

    if not remaining:
        print("MITRE collection is already complete.")
        return

    print("Loading embedding model...")
    model = SentenceTransformer(MODEL_NAME)

    uploaded = 0

    for start in range(0, len(remaining), BATCH_SIZE):
        batch = remaining[start:start + BATCH_SIZE]

        texts = [item["text"] for item in batch]

        embeddings = model.encode(
            texts,
            batch_size=BATCH_SIZE,
            normalize_embeddings=True,
            show_progress_bar=False,
        )

        points = []

        for item, embedding in zip(batch, embeddings):
            point_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"mitre:{item['technique_id']}"
                )
            )

            points.append(
                PointStruct(
                    id=point_id,
                    vector=embedding.tolist(),
                    payload=item,
                )
            )

        client.upsert(
            collection_name=COLLECTION_NAME,
            points=points,
        )

        uploaded += len(points)

        print(
            f"Uploaded {uploaded}/{len(remaining)} "
            f"new MITRE techniques"
        )

    print("\nMITRE resume complete.")


if __name__ == "__main__":
    main()