from sentence_transformers import SentenceTransformer

MODEL_NAME = "BAAI/bge-large-en-v1.5"

print("Loading embedding model...")
model = SentenceTransformer(MODEL_NAME)

texts = [
    "Wazuh detects security events on Windows endpoints.",
    "MITRE ATT&CK describes adversary tactics and techniques.",
]

embeddings = model.encode(
    texts,
    normalize_embeddings=True
)

print("Embedding shape:", embeddings.shape)
print("Vector dimension:", embeddings.shape[1])