import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from .extractor import extract_event_info
from .generator import generate_mitigation_guide
from .retriever import retrieve_all_context
from .wazuh_client import get_latest_alert

logger = logging.getLogger(__name__)


app = FastAPI(
    title="SERC - Security Event Response Copilot",
    version="1.0.0",
)


@app.get("/")
def root():
    return {
        "name": "SERC - Security Event Response Copilot",
        "status": "running",
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
    }


@app.get("/analyze-latest-alert")
def analyze_latest_alert():
    try:
        alert = get_latest_alert()

        if not alert:
            raise HTTPException(
                status_code=404,
                detail="No Wazuh alerts found for the configured agent.",
            )

        extracted = extract_event_info(alert)

        contexts = retrieve_all_context(extracted)

        guide = generate_mitigation_guide(
            extracted,
            contexts,
        )

        return {
            "raw_alert": alert,
            "extracted_event": extracted,
            "retrieved_context": contexts,
            "mitigation_guide": guide,
        }

    except HTTPException:
        raise

    except Exception:
        logger.exception("Alert analysis failed")
        raise HTTPException(status_code=500, detail="Alert analysis failed. Check server logs.")


@app.get("/copilot", include_in_schema=False)
def copilot():
    return FileResponse(Path(__file__).with_name("frontend.html"))