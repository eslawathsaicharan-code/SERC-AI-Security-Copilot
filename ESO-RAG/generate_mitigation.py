import json
import os
import re
from pathlib import Path

from dotenv import load_dotenv
from groq import Groq
from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer


load_dotenv()

QDRANT_URL = "http://localhost:6333"
EMBEDDING_MODEL = "BAAI/bge-large-en-v1.5"
GROQ_MODEL = os.getenv(
    "GROQ_MODEL",
    "openai/gpt-oss-120b"
)

TOP_K = 3

EXTRACTED_EVENT_FILE = Path("extracted_event.txt")
OUTPUT_FILE = Path("mitigation_guide.md")

COLLECTIONS = [
    "general_knowledge",
    "nist_csf",
    "mitre_attck",
]


# Initialize clients

qdrant = QdrantClient(url=QDRANT_URL)
embedder = SentenceTransformer(EMBEDDING_MODEL)
groq = Groq()


# Load extracted alert

def load_extracted_event() -> str:
    if not EXTRACTED_EVENT_FILE.exists():
        raise FileNotFoundError(
            f"{EXTRACTED_EVENT_FILE} not found."
        )

    return EXTRACTED_EVENT_FILE.read_text(
        encoding="utf-8"
    ).strip()


# Retrieve context

def retrieve_context(
    collection_name: str,
    query_text: str,
):
    query_vector = embedder.encode(
        query_text,
        normalize_embeddings=True,
    ).tolist()

    return qdrant.query_points(
        collection_name=collection_name,
        query=query_vector,
        with_payload=True,
        limit=TOP_K,
    ).points

def retrieve_mitre_filtered(query_text: str, technique_id: str | None, limit: int = 10):
    """Fetch extra MITRE candidates, keep only the matching technique family, return top TOP_K."""
    query_vector = embedder.encode(
        query_text,
        normalize_embeddings=True,
    ).tolist()

    hits = qdrant.query_points(
        collection_name="mitre_attck",
        query=query_vector,
        with_payload=True,
        limit=limit,
    ).points

    if technique_id:
        hits = [
            h for h in hits
            if (h.payload or {}).get("technique_id") == technique_id
            or str((h.payload or {}).get("technique_id", "")).startswith(technique_id + ".")
        ]

    return hits[:TOP_K]


def format_context(results) -> str:
    if not results:
        return "No relevant context retrieved."

    blocks = []

    for i, result in enumerate(results, start=1):
        payload = result.payload or {}

        block = [
            f"Result {i}",
            f"Similarity: {result.score:.4f}",
            f"Source: {payload.get('source', 'Not available')}",
            f"Type: {payload.get('type', 'Not available')}",
        ]

        if payload.get("technique_id"):
            block.append(
                f"Technique ID: {payload['technique_id']}"
            )

        if payload.get("technique_name"):
            block.append(
                f"Technique Name: {payload['technique_name']}"
            )

        block.append(
            f"Text: {payload.get('text', 'Not available')}"
        )

        blocks.append("\n".join(block))

    return "\n\n---\n\n".join(blocks)


# Final LLM generation

def generate_guide(
    extracted_event: str,
    context_general: str,
    context_nist: str,
    context_mitre: str,
) -> str:

    context_general = context_general[:2500]
    context_nist = context_nist[:2000]
    context_mitre = context_mitre[:5000]

    system_prompt = """
You are a careful cybersecurity incident-response copilot.

Evidence discipline is mandatory.

The observed Wazuh alert is the authoritative source for:
- what event occurred
- rule ID
- rule level
- agent
- timestamp
- log message
- MITRE information explicitly reported by Wazuh
- compliance tags explicitly reported by Wazuh

Retrieved knowledge is contextual guidance only.

Never invent or infer missing facts.

Never:
- claim an attack occurred unless the evidence demonstrates it
- call Rule Level 3 "Medium", "High", or "Low" unless that label is
  explicitly present in the supplied evidence
- invent NIST CSF subcategory IDs
- invent MITRE technique IDs
- invent ATT&CK version numbers
- silently replace one ATT&CK ID with another
- claim that two ATT&CK IDs are equivalent unless the supplied
  evidence explicitly establishes that mapping
- invent indicators of compromise
- invent malicious processes, users, IP addresses, files, or commands

If information is absent, say:
"Not available."

When Wazuh and the MITRE knowledge base provide different
technique identifiers for the same technique name, preserve both
identifiers and clearly describe them as coming from different
source contexts. Do not choose one as the "correct" replacement.

Recommendations must distinguish:
1. what was actually observed,
2. what should be investigated,
3. what action should be taken if malicious activity is confirmed.

Do not overstate the evidence. Any inference about origin, intent, or process (for example, a local script) must be labeled with "possible" or "may", and must never be stated as a finding. Never describe the event as benign or a false positive. Say "no evidence of malicious activity in this alert" instead. Do not call one technique more plausible than another based on a single event.

Use the host name exactly as it appears in the alert. Do not invent or expand a host name.

Describe svchost.exe only as the reported caller process, not as the process that made the request.

Any inference about origin or intent must start with "possibly" or "may." Example: "Possibly a local service or script."

Cite only technique IDs that appear in the Wazuh alert or in the MITRE ATT&CK CONTEXT section. If a technique you want to discuss is not in those sections, write "Not available in supplied context" instead of naming it.

If the Wazuh alert reports no MITRE information, write "MITRE information reported by Wazuh: Not available." Do not infer one from the retrieved context.

MITRE authority: You may name only the technique on the "MITRE Technique" line of the extracted event (reported by Wazuh) and the techniques listed in the MITRE ATT&CK CONTEXT section. Do not mention T1531 or any other technique ID anywhere in the guide, including in tables, unless that ID appears on that line. Do not list or discuss retrieved techniques that are not on that line. The technique ID reported by Wazuh may be stated once, in the Observed Evidence table, labelled as reported by Wazuh; do not present it as supported by the evidence. Label a technique "Reported by Wazuh" only if its ID appears in the raw Wazuh alert JSON. Label T1110.001 "Retrieved context" unless the raw alert contains it. Use "Possibly" rather than "Yes" for any technique fit. Host naming: refer to the affected system only by the Wazuh agent name from the extracted event (ProjectSchool-Windows). Do not use the computer, workstation, or domain names from the raw alert JSON.

"""

    raw_alert = Path("sample_alert.json").read_text(encoding="utf-8")

    user_prompt = f"""
Generate a concise Markdown incident-response guide.

==============================
RAW WAZUH ALERT (JSON)
==============================
{raw_alert}

==============================
OBSERVED WAZUH ALERT
==============================
{extracted_event}

==============================
GENERAL INCIDENT-RESPONSE CONTEXT
==============================
{context_general}

==============================
NIST CSF 2.0 CONTEXT
==============================
{context_nist}

==============================
MITRE ATT&CK CONTEXT
==============================
{context_mitre}

==============================
OUTPUT FORMAT
==============================

# Incident Summary

Briefly describe the event actually observed. Use the phrase "reported caller process" for svchost.exe. Do not use "originated from" or "made by.". Do not say the process made the request.

## Observed Evidence

Use only facts explicitly present in the Wazuh alert.

Include:
- Agent
- Rule ID
- Rule Level
- Timestamp
- Log Details
- MITRE information reported by Wazuh
- Compliance references reported by Wazuh

## Assessment

Explain:
- what the event indicates
- what it does not prove
- why further verification may be necessary

Do not label the event an attack unless the evidence supports that conclusion.

## Recommended Actions

Provide practical, ordered investigation steps.

Prioritize:
1. Verify the Wazuh agent/service state.
2. Check host and network connectivity.
3. Review relevant Windows/Wazuh events around the timestamp.
4. Look for correlated security events.
5. Determine whether the event was administrative, operational, network-related, or potentially malicious, based only on what the alert shows. If the alert does not show enough, say so.
6. Describe containment/remediation only when justified by evidence.

Rules:
- Never state that an incident is resolved, closed, benign, or safe. Recommend verification steps only, and leave the final determination to the analyst.
- Use retrieved context only when it directly supports the alert. Ignore unrelated entries.
- Separate what the alert states from what still needs verification.
- Map containment and remediation actions to RESPOND. Use RECOVER only for restoring normal operations.
- Do not end the checklist with a statement about closing the incident.

## NIST CSF Alignment

Relate the recommendations to the NIST CSF Functions
(DETECT, RESPOND, RECOVER, etc.) only where the retrieved context
supports the relationship.

Map containment, eradication, and remediation actions to RESPOND. Use RECOVER only for restoring normal operations.

Do not invent exact CSF subcategory identifiers.

## MITRE ATT&CK Context

Compare the observed evidence with each retrieved ATT&CK technique.

The MITRE ATT&CK CONTEXT section lists several techniques. The MITRE table must contain one row for each of them, with its ID and name, even when the fit is "Does not fit." Do not drop any row. Add a "Source" column to the MITRE table. Mark each row "Reported by Wazuh" if the technique appears in the alert, or "Retrieved context" if it appears only in the MITRE ATT&CK CONTEXT section.

Do not state that an account exists, is valid, or is enabled unless the alert says so. Use "possibly" for examples of what might have made the logon.

For each retrieved technique that could describe the observed behavior:
- give its ID and name,
- state whether it fits the evidence, and why, using only the supplied evidence.

State the MITRE identifier reported by Wazuh and say whether the evidence supports it.
Do not dismiss a retrieved technique only because Wazuh did not report it.
If the Wazuh identifier does not fit the evidence, say so.

Do not invent a specific ATT&CK version or claim an exact historical mapping unless the source explicitly provides it.

## Verification

Give a concise checklist for confirming whether the issue is
resolved.

Do not mention JSON, prompts, retrieved chunks, or internal
processing.

In the Observed Evidence section, do NOT copy the raw log. Write Log Details as one short line of no more than 25 words, covering only: the event description, the target account, the failure reason, and the source IP if present. Leave out process IDs, SIDs, status codes, and compliance details. If a field is absent, write "Not available." Never use HTML tags.
"""


    response = groq.chat.completions.create(
        model=GROQ_MODEL,
        messages=[
            {
                "role": "system",
                "content": system_prompt,
            },
            {
                "role": "user",
                "content": user_prompt,
            },
        ],
        temperature=0.1,
        max_tokens=4000,
    )

    return response.choices[0].message.content


# Main

def main():
    print("Loading extracted event...")
    extracted_event = load_extracted_event()

    print("Retrieving general knowledge...")
    general_results = retrieve_context(
        "general_knowledge",
        extracted_event,
    )

    print("Retrieving NIST CSF context...")
    nist_results = retrieve_context(
        "nist_csf",
        extracted_event,
    )

    print("general hits:", len(general_results), "| nist hits:", len(nist_results))

    tech = re.search(r"MITRE Technique:\s*(.+)", extracted_event)

    tech_tid = re.search(r"T\d{4}(?:\.\d{3})?", tech.group(1)) if tech else None
    alert_tid = tech_tid.group(0) if tech_tid else None

    tactic = re.search(r"MITRE Tactic:\s*(.+)", extracted_event)
    desc = re.search(r"Description:\s*(.+)", extracted_event)
    
    mitre_query = (
        f"MITRE ATT&CK technique {tech.group(1) if tech else "Not available"}. "
        f"Tactics: {tactic.group(1) if tactic else ''}. "
        f"Related activity: {desc.group(1) if desc else ''}"
    )


    print("Retrieving MITRE ATT&CK context...")
    mitre_results = retrieve_mitre_filtered(
        mitre_query,
        alert_tid
    )

    print("MITRE IDs retrieved:", [h.payload.get("technique_id") for h in mitre_results])

    context_general = format_context(
        general_results
    )

    context_nist = format_context(
        nist_results
    )

    context_mitre = format_context(
        mitre_results
    )

    print("Generating final mitigation guide...")

    guide = generate_guide(
        extracted_event,
        context_general,
        context_nist,
        context_mitre,
    )

    print("\n" + "=" * 80)
    print("FINAL MITIGATION GUIDE")
    print("=" * 80)
    print(guide)

    OUTPUT_FILE.write_text(
        guide,
        encoding="utf-8",
    )

    print(
        f"\nSaved to {OUTPUT_FILE}"
    )


if __name__ == "__main__":
    main()