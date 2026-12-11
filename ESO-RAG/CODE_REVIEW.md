# ESO-RAG code review and cleanup

## Scope
Reviewed the uploaded ZIP, excluding third-party `.venv` and bytecode from the source audit.
25 original Python files passed syntax compilation. The original archive had no standalone
frontend source; `src/` and `tests/` were empty. FastAPI provided Swagger UI.
The new `/copilot` page is an optional same-origin frontend, not a replacement for Wazuh Dashboard.

## Changes
- Removed decorative comment separators, redundant step-number comments, duplicate `re` import,
  empty rule override, obsolete hard-coded hostname and token/LLM diagnostic output.
- Kept substantive documentation, prompts, evaluation scripts, source attribution and knowledge files.
- Reused one embedding across the three live retrieval collections; loaded model and client lazily.
- Made live indexer TLS verification configurable and enabled by default. For local self-signed
  certificates set INDEXER_CA_BUNDLE to the CA file. Only for an isolated lab, an explicit
  INDEXER_VERIFY_TLS=false restores old behavior.
- Prevented unconfirmed collection deletion in reset_collection.py.
- Removed a hard-coded failed-logon bias from the legacy CLI's MITRE query and passed the
  observed technique ID to the existing filter.
- Added same-origin frontend, masked internal errors, separated extraction system instructions
  from alert data, and strengthened the mitigation prompt against unsupported mapping and
  premature destructive actions.
- Added a credential-free environment template, observed dependency versions, and mock API tests.

## Validation performed
All original Python files compiled; JSON files parsed. FastAPI TestClient checks passed for
root, health, Swagger docs, /copilot, analysis success and response schema, no-alert 404,
and sanitized 500. External services were mocked. Browser interaction and live Wazuh,
Qdrant, model inference and Groq calls were NOT tested in this environment.

## Remaining issues
- Stage 13 collection routing and relevance thresholds require a separate evaluated change.
  The prompt improvements are not a deterministic guarantee against bad advice.
- Ingestion uses random UUIDs for points; repeated ingestion can duplicate data. Do not
  re-ingest or reset existing collections until backup and migration/deduplication are planned.
- The retrieval metrics script expects `evaluation/retrieval_judgement_graded_review.csv`;
  only an XLSX review workbook is present. Export the graded sheet to CSV before rerunning.
- Offline ML baseline evaluation exists, but no live ML inference call appears in FastAPI.
- Legacy diagnostic scripts may still bypass TLS verification and some are standalone scripts
  with import-time side effects. Do not import/run them indiscriminately.
- API has no application-level authentication; keep bound to loopback for this prototype.
  GET analysis triggers remote API work; use POST/auth/rate limits for production.
- `/health` is liveness only, not a check of external services.
- Raw alerts can contain sensitive data. Review data-sharing policy before sending to an LLM.
- No evidence of separate Docker compose or VM export in this ZIP. Restore these separately.
- requirements-observed.txt records installed versions found in the old environment; package
  availability and clean installation have not been checked.
- No claim of AI authorship detection or elimination is made. Cleanup is for maintainability.

## Run locally (PowerShell)
Keep original project and database. Extract this ZIP into a NEW folder. Copy your existing
`.env` privately into the new project, review the TLS settings, and use a compatible Python
environment. The archive excludes the old Windows `.venv`, which should not be copied across systems.

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
    .\.venv\Scripts\python.exe -m unittest discover -s tests -v
    .\.venv\Scripts\python.exe -m uvicorn serc_app.main:app --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000/copilot or /docs. Start the existing Wazuh and Qdrant services
first before clicking Analyze. Do not run reset_collection.py or ingest_knowledge.py just
to test the application. For local test failures, inspect the server terminal and redact credentials.
