from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer

QUERY = "What is the difference between a vulnerability and a threat?"
COLLECTION = "general_knowledge"

client = QdrantClient(url="http://localhost:6333")
model = SentenceTransformer("BAAI/bge-large-en-v1.5")

# Queries use the same normalization as the ingested documents
vec = model.encode(QUERY, normalize_embeddings=True).tolist()

hits = client.query_points(collection_name=COLLECTION, query=vec, limit=3).points

for i, hit in enumerate(hits, 1):
    print(f"\n--- Result {i} (score {hit.score:.3f}) ---")
    print(str(hit.payload)[:300])
