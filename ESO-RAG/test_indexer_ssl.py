
import os
import ssl
import requests
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter

load_dotenv()

INDEXER_URL = os.getenv("INDEXER_URL")
USERNAME = os.getenv("INDEXER_USERNAME")
PASSWORD = os.getenv("INDEXER_PASSWORD")
CA_CERT = os.getenv("INDEXER_CA_BUNDLE")


class SSLContextAdapter(HTTPAdapter):
    def __init__(self, ssl_context, **kwargs):
        self.ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        kwargs["ssl_context"] = self.ssl_context
        super().init_poolmanager(
            connections, maxsize, block=block, **kwargs
        )


# Keep certificate-chain and hostname verification enabled.
context = ssl.create_default_context(cafile=CA_CERT)
context.check_hostname = True
context.verify_mode = ssl.CERT_REQUIRED

# Disable only strict X.509 extension checks.
context.verify_flags &= ~ssl.VERIFY_X509_STRICT

session = requests.Session()
session.auth = (USERNAME, PASSWORD)
session.mount("https://", SSLContextAdapter(context))

try:
    response = session.get(INDEXER_URL, timeout=15)

    print("TLS connection successful!")
    print("HTTP status:", response.status_code)

except requests.exceptions.SSLError as error:
    print("SSL error:", error)

except requests.exceptions.RequestException as error:
    print("Connection error:", error)
