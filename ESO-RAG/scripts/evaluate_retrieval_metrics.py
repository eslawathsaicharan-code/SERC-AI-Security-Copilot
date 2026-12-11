#!/usr/bin/env python3
"""Compute graded retrieval metrics from the exported Graded Review CSV.

Place this file in <project>/scripts/ and
retrieval_judgement_graded_review.csv in <project>/evaluation/.

Metric caveat: nDCG's ideal ranking and recall denominators use only the
five judged candidates retrieved for each query/collection, not all Qdrant
documents. This is a pooled-candidate benchmark.
"""
import csv
import math
import statistics
from collections import defaultdict, Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "evaluation" / "retrieval_judgement_graded_review.csv"
OUTPUT = ROOT / "evaluation" / "retrieval_metrics_final.csv"
SUMMARY = ROOT / "evaluation" / "retrieval_metrics_final_summary.csv"

def read_rows(path):
    with path.open(newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    required = {"query_id", "collection", "rank", "final_grade_0_2"}
    if not rows or not required.issubset(rows[0]):
        raise SystemExit(f"Input must include columns: {sorted(required)}")
    clean = []
    for row in rows:
        grade_text = (row.get("final_grade_0_2") or "").strip()
        if grade_text == "":
            raise SystemExit("Every candidate row must have a final grade before scoring.")
        try:
            grade = int(grade_text)
            rank = int(row["rank"])
        except ValueError as exc:
            raise SystemExit(f"Invalid rank/grade in row: {row}") from exc
        if grade not in (0, 1, 2):
            raise SystemExit(f"Grade must be 0, 1, or 2; got {grade}")
        row["_grade"] = grade
        row["_rank"] = rank
        clean.append(row)
    return clean

def gain(grade):
    return (2 ** grade) - 1

def evaluate_group(query_id, collection, group):
    group = sorted(group, key=lambda row: row["_rank"])
    if len(group) < 3:
        raise SystemExit(f"{query_id}/{collection} has fewer than 3 candidates.")
    top3 = group[:3]
    top5 = group[:5]
    grades3 = [row["_grade"] for row in top3]
    grades5 = [row["_grade"] for row in top5]
    dcg = sum(gain(grade) / math.log2(rank + 1)
              for rank, grade in enumerate(grades3, start=1))
    ideal = sorted(grades5, reverse=True)[:3]
    idcg = sum(gain(grade) / math.log2(rank + 1)
               for rank, grade in enumerate(ideal, start=1))
    n_dcg = dcg / idcg if idcg else None
    rel_pool = sum(grade >= 1 for grade in grades5)
    rel_top3 = sum(grade >= 1 for grade in grades3)
    grade_sum_pool = sum(grades5)
    grade_sum_top3 = sum(grades3)
    return {
        "query_id": query_id,
        "collection": collection,
        "candidate_count": len(group),
        "grade0_count": sum(g == 0 for g in grades5),
        "grade1_count": sum(g == 1 for g in grades5),
        "grade2_count": sum(g == 2 for g in grades5),
        "nDCG@3_top5_pool_ideal": n_dcg,
        "Precision@1_grade_ge_1": 1 if grades3[0] >= 1 else 0,
        "Precision@3_grade_ge_1": rel_top3 / 3,
        "Strict_Precision@3_grade_2": sum(g == 2 for g in grades3) / 3,
        "Normalized_graded_Precision@3": grade_sum_top3 / 6,
        "Precision@5_grade_ge_1": rel_pool / 5,
        "Relevant_candidates_in_top5": rel_pool,
        "Relevant_candidates_in_top3": rel_top3,
        "Pooled_candidate_Recall@3": rel_top3 / rel_pool if rel_pool else None,
        "Grade_sum_top5_pool": grade_sum_pool,
        "Grade_sum_top3": grade_sum_top3,
        "Graded_pooled_gain_Recall@3": grade_sum_top3 / grade_sum_pool if grade_sum_pool else None,
    }

def main():
    rows = read_rows(INPUT)
    groups = defaultdict(list)
    for row in rows:
        groups[(row["query_id"], row["collection"])].append(row)

    results = []
    for (query_id, collection), group in sorted(
        groups.items(), key=lambda pair: (pair[0][0], pair[0][1])
    ):
        results.append(evaluate_group(query_id, collection, group))

    if not results:
        raise SystemExit("No query/collection groups found.")

    metric_keys = [
        "nDCG@3_top5_pool_ideal",
        "Precision@1_grade_ge_1",
        "Precision@3_grade_ge_1",
        "Strict_Precision@3_grade_2",
        "Normalized_graded_Precision@3",
        "Precision@5_grade_ge_1",
        "Pooled_candidate_Recall@3",
        "Graded_pooled_gain_Recall@3",
    ]
    definitions = {
        "nDCG@3_top5_pool_ideal": "Ideal order computed from the judged top-five candidate pool; n/a if ideal gain is zero.",
        "Precision@1_grade_ge_1": "Grade >= 1.",
        "Precision@3_grade_ge_1": "Grade >= 1.",
        "Strict_Precision@3_grade_2": "Grade 2 only.",
        "Normalized_graded_Precision@3": "Sum of grades at top 3 divided by 6.",
        "Precision@5_grade_ge_1": "Grade >= 1 across the five judged candidates.",
        "Pooled_candidate_Recall@3": "Relevant top 3 / relevant top-5 pool; not full-collection recall.",
        "Graded_pooled_gain_Recall@3": "Sum of top-3 grades / top-5 grade sum.",
    }

    with OUTPUT.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    with SUMMARY.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["metric", "mean", "applicable_pairs", "total_pairs", "definition_limitation"])
        for key in metric_keys:
            present = [row[key] for row in results if row[key] is not None]
            writer.writerow([
                key,
                round(statistics.mean(present), 6) if present else "",
                len(present),
                len(results),
                definitions[key],
            ])

        grade_counts = Counter(row["_grade"] for row in rows)
        writer.writerow(["Rows with final grades", len(rows), len(rows), len(rows), "Check for all rows graded"])
        for grade in (0, 1, 2):
            writer.writerow([f"Grade {grade} count", grade_counts[grade], len(rows), len(rows),
                             "Current supplied labels; review/approve before publication"])

    print(f"Candidate rows scored: {len(rows)}")
    print(f"Query/collection pairs: {len(results)}")
    print("\nMacro means (n/a groups excluded where metric undefined):")
    for key in metric_keys:
        present = [row[key] for row in results if row[key] is not None]
        print(f"  {key}: {statistics.mean(present):.4f} ({len(present)}/{len(results)} pairs)")
    print(f"\nDetail: {OUTPUT}")
    print(f"Summary: {SUMMARY}")
    print("Reminder: recall and nDCG ideal ranks are limited to the judged top-five candidate pool.")

if __name__ == "__main__":
    main()
