"""Run: python -m unittest discover -s tests -v"""
import importlib
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

from fastapi.testclient import TestClient


class ApiContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict("sys.modules", {
            "groq": SimpleNamespace(Groq=Mock()),
            "qdrant_client": SimpleNamespace(QdrantClient=Mock()),
            "sentence_transformers": SimpleNamespace(SentenceTransformer=Mock()),
        }):
            cls.module = importlib.import_module("serc_app.main")
        cls.client = TestClient(cls.module.app)

    def test_health_and_ui(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/health").json(), {"status": "ok"})
        self.assertEqual(self.client.get("/docs").status_code, 200)
        response = self.client.get("/copilot")
        self.assertEqual(response.status_code, 200)
        self.assertIn('fetch("/analyze-latest-alert"', response.text)

    def test_analysis_contract(self):
        alert = {"rule": {"id": "531", "level": 7}}
        context = {"general_knowledge": "test", "nist_csf": "test", "mitre_attck": "test"}
        with patch.object(self.module, "get_latest_alert", return_value=alert), \
             patch.object(self.module, "extract_event_info", return_value="event"), \
             patch.object(self.module, "retrieve_all_context", return_value=context), \
             patch.object(self.module, "generate_mitigation_guide", return_value="guide"):
            response = self.client.get("/analyze-latest-alert")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"raw_alert": alert, "extracted_event": "event",
                                           "retrieved_context": context, "mitigation_guide": "guide"})

    def test_missing_alert(self):
        with patch.object(self.module, "get_latest_alert", return_value=None):
            self.assertEqual(self.client.get("/analyze-latest-alert").status_code, 404)

    def test_internal_error_is_not_exposed(self):
        with patch.object(self.module, "get_latest_alert", side_effect=RuntimeError("test-secret")), \
             patch.object(self.module.logger, "exception"):
            response = self.client.get("/analyze-latest-alert")
        self.assertEqual(response.status_code, 500)
        self.assertNotIn("test-secret", response.text)


if __name__ == "__main__":
    unittest.main()
