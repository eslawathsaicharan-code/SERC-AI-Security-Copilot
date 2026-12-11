import csv
from collections import Counter, defaultdict
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import LeaveOneGroupOut
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "evaluation" / "wazuh_alert_dataset.csv"
OUT_ALERTS = ROOT / "evaluation" / "mitre_baseline_oof_predictions.csv"
OUT_GROUPS = ROOT / "evaluation" / "mitre_baseline_rule_group_results.csv"

with INPUT.open(newline="", encoding="utf-8-sig") as file:
    source_rows = list(csv.DictReader(file))

rows = [
    row for row in source_rows
    if row.get("mitre_id", "").strip()
    and row.get("rule_id", "").strip()
    and row.get("rule_description", "").strip()
]

if len(rows) < 2:
    raise SystemExit("Not enough labelled rows with rule IDs and descriptions.")

texts = [row["rule_description"].strip() for row in rows]
targets = [row["mitre_id"].strip() for row in rows]
groups = [row["rule_id"].strip() for row in rows]
classes = sorted(set(targets))

if len(classes) < 2:
    raise SystemExit("At least two MITRE technique labels are required.")

# Confirm each rule ID has a consistent target label.
rule_labels = defaultdict(set)
for rule_id, target in zip(groups, targets):
    rule_labels[rule_id].add(target)

conflicts = {
    rule_id: labels
    for rule_id, labels in rule_labels.items()
    if len(labels) != 1
}
if conflicts:
    raise SystemExit(
        f"Some rule IDs map to multiple MITRE IDs; inspect data first: {conflicts}"
    )

group_label_counts = Counter(
    next(iter(labels)) for labels in rule_labels.values()
)
rare_classes = [
    label for label in classes if group_label_counts[label] < 2
]
if rare_classes:
    raise SystemExit(
        "Cannot leave out a rule while retaining every class in training. "
        f"Classes supported by fewer than two rule IDs: {rare_classes}"
    )

print(f"Labelled alerts used: {len(rows)}")
print(f"Distinct rule IDs: {len(rule_labels)}")
print(f"Technique labels: {dict(Counter(targets))}")
print("\nEvaluation: leave one entire rule ID out at a time.")

def make_model():
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True,
            strip_accents="unicode",
            ngram_range=(1, 2),
        )),
        ("classifier", LogisticRegression(
            class_weight="balanced",
            max_iter=2000,
            random_state=42,
        )),
    ])

oof_rows = []
group_results = []

cv = LeaveOneGroupOut()

for train_indices, test_indices in cv.split(texts, targets, groups):
    test_rule_ids = sorted({groups[i] for i in test_indices})
    if len(test_rule_ids) != 1:
        raise RuntimeError("Expected exactly one held-out rule ID per fold.")

    held_rule = test_rule_ids[0]
    model = make_model()
    model.fit(
        [texts[i] for i in train_indices],
        [targets[i] for i in train_indices],
    )
    predictions = model.predict([texts[i] for i in test_indices])

    for idx, predicted in zip(test_indices, predictions):
        row = rows[idx]
        oof_rows.append({
            "timestamp": row.get("timestamp", ""),
            "agent_id": row.get("agent_id", ""),
            "rule_id": groups[idx],
            "rule_description": texts[idx],
            "actual_mitre_id": targets[idx],
            "predicted_mitre_id": predicted,
            "correct": str(predicted == targets[idx]).lower(),
        })

    # Score each excluded rule pattern once, not once per repeated alert.
    actual_group_label = next(iter(rule_labels[held_rule]))
    predicted_group_label = Counter(predictions).most_common(1)[0][0]

    group_results.append({
        "rule_id": held_rule,
        "rule_description": rows[test_indices[0]]["rule_description"],
        "alert_count": len(test_indices),
        "actual_mitre_id": actual_group_label,
        "predicted_mitre_id": predicted_group_label,
        "correct": str(predicted_group_label == actual_group_label).lower(),
    })

group_actual = [r["actual_mitre_id"] for r in group_results]
group_predicted = [r["predicted_mitre_id"] for r in group_results]

print("\n=== Primary results: held-out rule patterns ===")
print(f"Rule-group accuracy: {accuracy_score(group_actual, group_predicted):.3f}")
print(f"Rule-group balanced accuracy: {balanced_accuracy_score(group_actual, group_predicted):.3f}")
print(f"Rule-group macro F1: {f1_score(group_actual, group_predicted, labels=classes, average='macro', zero_division=0):.3f}")

print("\nPer-technique report (six independent rule groups only):")
print(classification_report(
    group_actual,
    group_predicted,
    labels=classes,
    zero_division=0,
))

print("Confusion matrix; labels order:")
print(classes)
print(confusion_matrix(group_actual, group_predicted, labels=classes))

for path, data in (
    (OUT_ALERTS, oof_rows),
    (OUT_GROUPS, group_results),
):
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=list(data[0].keys()))
        writer.writeheader()
        writer.writerows(data)

print(f"\nPer-alert predictions: {OUT_ALERTS}")
print(f"Per-rule evaluation:   {OUT_GROUPS}")
print("\nCaution: only six distinct rule patterns were evaluated.")
print("These scores assess mapping descriptions to Wazuh MITRE labels,")
print("not malicious-activity detection or real-world attack accuracy.")
