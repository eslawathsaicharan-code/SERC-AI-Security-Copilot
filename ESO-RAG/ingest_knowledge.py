from qdrant_client.models import VectorParams, Distance
import json
import uuid
from pathlib import Path

from nltk.tokenize import sent_tokenize
from pypdf import PdfReader
from qdrant_client import QdrantClient
from qdrant_client.models import PointStruct
from sentence_transformers import SentenceTransformer


PROJECT_ROOT = Path(__file__).resolve().parent
KNOWLEDGE_BASE = PROJECT_ROOT / "knowledge_base"

QDRANT_URL = "http://localhost:6333"
MODEL_NAME = "BAAI/bge-large-en-v1.5"
VECTOR_SIZE = 1024
CHUNK_SENTENCES = 5
BATCH_SIZE = 16


def extract_text_from_pdf(path: Path) -> str:
    reader = PdfReader(str(path))
    pages = []

    for page in reader.pages:
        text = page.extract_text() or ""
        pages.append(text)

    return "\n".join(pages)


def chunk_text(text: str, max_sentences: int = CHUNK_SENTENCES) -> list[str]:
    sentences = sent_tokenize(text)

    chunks = []

    for i in range(0, len(sentences), max_sentences):
        chunk = " ".join(sentences[i:i + max_sentences]).strip()

        if chunk:
            chunks.append(chunk)

    return chunks


def read_markdown_files(folder: Path) -> list[tuple[str, str]]:
    results = []

    for path in folder.rglob("*.md"):
        text = path.read_text(encoding="utf-8", errors="ignore").strip()

        if text:
            results.append((str(path.relative_to(KNOWLEDGE_BASE)), text))

    return results


def process_mitre_json(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    results = []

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

        text = f"Technique: {name}\n"
        if technique_id:
            text += f"Technique ID: {technique_id}\n"
        text += f"Description: {description}"

        results.append(
            {
                "text": text,
                "source": "enterprise-attack.json",
                "type": "mitre_attack_pattern",
                "technique_id": technique_id,
                "technique_name": name,
            }
        )

    return results


def ensure_collection(client, collection_name: str, vector_size: int = 1024):
    """Create the Qdrant collection if it doesn't exist yet."""
    existing = {c.name for c in client.get_collections().collections}
    if collection_name not in existing:
        client.create_collection(
            collection_name=collection_name,
            vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
        )
        print(f"[CREATE] {collection_name} (size={vector_size}, cosine)")


def embed_and_upload(
    client: QdrantClient,
    model: SentenceTransformer,
    chunks: list[dict],
    collection_name: str,
) -> None:

    if not chunks:
        print(f"[SKIP] No chunks for {collection_name}")
        return

    total = 0

    for start in range(0, len(chunks), BATCH_SIZE):
        batch = chunks[start:start + BATCH_SIZE]

        texts = [item["text"] for item in batch]

        embeddings = model.encode(
            texts,
            batch_size=BATCH_SIZE,
            normalize_embeddings=True,
            show_progress_bar=False,
        )

        points = []

        for item, embedding in zip(batch, embeddings):
            payload = dict(item)

            points.append(
                PointStruct(
                    id=str(uuid.uuid4()),
                    vector=embedding.tolist(),
                    payload=payload,
                )
            )

        ensure_collection(client, collection_name, vector_size=1024)

        client.upsert(
            collection_name=collection_name,
            points=points,
        )

        total += len(points)

        print(
            f"  Uploaded {total}/{len(chunks)} "
            f"to {collection_name}"
        )

    print(f"[DONE] {collection_name}: {total} points")


def main() -> None:
    print("Connecting to Qdrant...")
    client = QdrantClient(url=QDRANT_URL)

    print("Loading embedding model...")
    model = SentenceTransformer(MODEL_NAME)

    print("\n=== GENERAL KNOWLEDGE ===")

    general_chunks = []

    playbooks_path = KNOWLEDGE_BASE / "general_knowledge" / "playbooks"

    if playbooks_path.exists():
        for source, text in read_markdown_files(playbooks_path):
            for chunk in chunk_text(text):
                general_chunks.append(
                    {
                        "text": chunk,
                        "source": source,
                        "type": "socfortress_playbook",
                    }
                )

    print(f"General knowledge chunks: {len(general_chunks)}")

    embed_and_upload(
        client,
        model,
        general_chunks,
        "general_knowledge",
    )

    print("\n=== NIST CSF ===")

    nist_chunks = []

    nist_path = KNOWLEDGE_BASE / "nist_csf" / "csf_2.0.pdf"

    text = extract_text_from_pdf(nist_path)

    for chunk in chunk_text(text):
        nist_chunks.append(
            {
                "text": chunk,
                "source": "csf_2.0.pdf",
                "type": "nist_csf",
            }
        )

    print(f"NIST CSF chunks: {len(nist_chunks)}")

    embed_and_upload(
        client,
        model,
        nist_chunks,
        "nist_csf",
    )

    print("\n=== MITRE ATT&CK ===")

    mitre_path = (
        KNOWLEDGE_BASE
        / "mitre_attck"
        / "enterprise-attack.json"
    )

    mitre_chunks = process_mitre_json(mitre_path)

    print(f"MITRE techniques: {len(mitre_chunks)}")

    embed_and_upload(
        client,
        model,
        mitre_chunks,
        "mitre_attck",
    )

    print("\n=== INGESTION COMPLETE ===")


if __name__ == "__main__":
    main()