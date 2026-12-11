import argparse
from qdrant_client import QdrantClient

COLLECTIONS = ["general_knowledge", "mitre_attck", "nist_csf"]


def main():
    parser = argparse.ArgumentParser(description="Delete ESO-RAG collections only with explicit confirmation.")
    parser.add_argument("--confirm-delete-all", action="store_true")
    args = parser.parse_args()
    if not args.confirm_delete_all:
        parser.error("No collections deleted. Back up your database before using --confirm-delete-all.")
    client = QdrantClient(url="http://localhost:6333")
    for name in COLLECTIONS:
        if client.collection_exists(name):
            client.delete_collection(name)
            print(f"Deleted {name}")


if __name__ == "__main__":
    main()
