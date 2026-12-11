
import os
import ssl

import requests
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter


load_dotenv()

INDEXER_URL = os.getenv("INDEXER_URL", "https://localhost:9200")
INDEXER_USER = os.getenv("INDEXER_USERNAME", "admin")
INDEXER_PASSWORD = os.getenv("INDEXER_PASSWORD")
AGENT_ID = os.getenv("WAZUH_AGENT_ID", "001")

CA_BUNDLE = os.getenv("INDEXER_CA_BUNDLE")
VERIFY_TLS = os.getenv(
    "INDEXER_VERIFY_TLS", "true"
).lower() in {"1", "true", "yes"}


class SSLContextAdapter(HTTPAdapter):
    def __init__(self, ssl_context, **kwargs):
        self.ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        kwargs["ssl_context"] = self.ssl_context
        super().init_poolmanager(
            connections, maxsize, block=block, **kwargs
        )


def create_indexer_session():
    session = requests.Session()
    session.auth = (INDEXER_USER, INDEXER_PASSWORD)

    if CA_BUNDLE:
        context = ssl.create_default_context(cafile=CA_BUNDLE)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        if hasattr(ssl, "VERIFY_X509_STRICT"):
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT

        session.mount("https://", SSLContextAdapter(context))

    else:
        session.verify = VERIFY_TLS

    return session


def get_latest_alert():
    if not INDEXER_PASSWORD:
        raise RuntimeError("INDEXER_PASSWORD is missing from .env")

    query = {
        "size": 1,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"term": {"agent.id": AGENT_ID}},
    }

    session = create_indexer_session()

    response = session.post(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        json=query,
        timeout=15,
    )

    response.raise_for_status()

    data = response.json()

    hits = data.get("hits", {}).get("hits", [])

    if not hits:
        return None

    return hits[0]["_source"]
