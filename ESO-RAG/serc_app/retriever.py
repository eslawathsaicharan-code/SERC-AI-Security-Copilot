import os
from functools import lru_cache

from dotenv import load_dotenv
from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer


load_dotenv()
QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")

EMBEDDING_MODEL = "BAAI/bge-large-en-v1.5"

TOP_K = 2

COLLECTIONS = [
    "general_knowledge",
    "nist_csf",
    "mitre_attck",
]


@lru_cache(maxsize=1)
def get_client():
    return QdrantClient(url=QDRANT_URL)


@lru_cache(maxsize=1)
def get_model():
    return SentenceTransformer(EMBEDDING_MODEL)


def query_collection(vector, collection_name, top_k):
    return get_client().query_points(
        collection_name=collection_name, query=vector,
        with_payload=True, limit=top_k,
    ).points


def search_collection(
    query_text: str,
    collection_name: str,
    top_k: int = TOP_K,
):
    query_vector = get_model().encode(
        query_text,
        normalize_embeddings=True,
    ).tolist()

    return query_collection(query_vector, collection_name, top_k)


def format_context(results) -> str:
    if not results:
        return "No relevant context retrieved."

    blocks = []

    for i, result in enumerate(
        results,
        start=1
    ):
        payload = result.payload or {}

        blocks.append(
            "\n".join(
                [
                    f"Result {i}",
                    f"Similarity: {result.score:.4f}",
                    f"Source: {payload.get('source', 'Not available')}",
                    f"Type: {payload.get('type', 'Not available')}",
                    f"Technique ID: {payload.get('technique_id', 'Not available')}",
                    f"Technique: {payload.get('technique_name', 'Not available')}",
                    f"Text: {payload.get('text', 'Not available')}",
                ]
            )
        )

    return "\n\n---\n\n".join(blocks)


def retrieve_all_context(
    extracted_text: str
):
    contexts = {}
    vector = get_model().encode(extracted_text, normalize_embeddings=True).tolist()

    for collection in COLLECTIONS:
        results = query_collection(vector, collection, TOP_K)

        contexts[collection] = format_context(
            results
        )

    return contexts