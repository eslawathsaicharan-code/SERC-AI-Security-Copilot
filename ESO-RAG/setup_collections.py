from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams

client = QdrantClient(url="http://localhost:6333")

collections = [
    "general_knowledge",
    "nist_csf",
    "mitre_attck"
]

for name in collections:
    if client.collection_exists(name):
        print(f"{name} already exists")
        continue

    client.create_collection(
        collection_name=name,
        vectors_config=VectorParams(
            size=1024,
            distance=Distance.COSINE
        )
    )

    print(f"Created collection: {name}")