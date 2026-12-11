import os

import requests
import urllib3
from dotenv import load_dotenv

load_dotenv()

urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

WAZUH_API_URL = os.getenv("WAZUH_API_URL")
USERNAME = os.getenv("WAZUH_API_USERNAME")
PASSWORD = os.getenv("WAZUH_API_PASSWORD")


def get_token() -> str:
    if not WAZUH_API_URL or not USERNAME or not PASSWORD:
        raise RuntimeError(
            "Missing Wazuh API settings in .env"
        )

    response = requests.post(
        f"{WAZUH_API_URL}/security/user/authenticate",
        auth=(USERNAME, PASSWORD),
        verify=False,
        timeout=15,
    )

    response.raise_for_status()

    return response.json()["data"]["token"]


def main() -> None:
    token = get_token()

    print("Authentication successful.")

    response = requests.get(
        f"{WAZUH_API_URL}/",
        headers={
            "Authorization": f"Bearer {token}"
        },
        verify=False,
        timeout=15,
    )

    response.raise_for_status()

    print("Authenticated API request successful.")
    print(response.json())


if __name__ == "__main__":
    main()