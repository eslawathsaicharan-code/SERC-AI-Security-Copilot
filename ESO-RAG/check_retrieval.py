import re
from generate_mitigation import (
    COLLECTIONS, TOP_K, load_extracted_event, retrieve_context
)

event = load_extracted_event()

tech = re.search(r"MITRE Technique:\s*(.+)", event)
tactic = re.search(r"MITRE Tactic:\s*(.+)", event)
desc = re.search(r"Description:\s*(.+)", event)

query = (
    f"MITRE ATT&CK technique {tech.group(1) if tech else ''}. "
    f"Tactics: {tactic.group(1) if tactic else ''}. "
    f"Related activity: {desc.group(1) if desc else ''}"
)
print("QUERY:", query, "\n")

for c in COLLECTIONS:
    name = c if isinstance(c, str) else (c.get("name") if isinstance(c, dict) else c[0])
    print("=" * 70)
    print("COLLECTION:", name)
    res = retrieve_context(name, query)
    for i, p in enumerate(res, 1):
        pl = p.payload or {}
        print(f"{i}. score={p.score:.4f} | {pl.get('technique_id', '-')} | "
              f"{pl.get('technique_name', pl.get('source', '-'))}")
        print("   ", (pl.get("text") or "")[:120].replace("\n", " "))
