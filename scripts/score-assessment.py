#!/usr/bin/env python3
"""Score offline assessment results against reviewer-labeled cases.

Run: python3 scripts/score-assessment.py labeled-cases.json
Input is a JSON array. Each case has:
  id: unique case identifier
  expected: unique issue IDs supported by the supplied evidence
  complete: whether the supplied evidence can establish full coverage
  results: {product: {issues: [reviewer-assigned issue IDs], coverage:
                      "reviewed" | "partial" | "inconclusive"}}

Use the same case, evidence and issue IDs for every product. Assign distinct
IDs to distinct false alarms, and repeat an ID for duplicate observations.
This script only scores saved output; it does not start any assessment.
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def issue_ids(value):
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ValueError("issue IDs must be a list of nonempty strings")
    return value


def score(cases):
    if not isinstance(cases, list) or not cases:
        raise ValueError("expected at least one labeled case")
    counters = defaultdict(lambda: Counter(
        known_issues_identified=0, missed_known_issues=0, false_alarms=0,
        duplicate_observations=0, incomplete_cases_reported_reviewed=0,
        partial_or_inconclusive_cases=0,
    ))
    case_ids = set()
    products = None
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each case must be an object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id or case_id in case_ids:
            raise ValueError("each case must have a unique nonempty ID")
        case_ids.add(case_id)
        expected = issue_ids(case.get("expected"))
        complete = case.get("complete")
        results = case.get("results")
        if len(expected) != len(set(expected)) or not isinstance(complete, bool):
            raise ValueError(f"{case_id}: expected IDs must be unique and complete must be a boolean")
        if not isinstance(results, dict) or not results or "" in results:
            raise ValueError(f"{case_id}: missing product results")
        if products is None:
            products = set(results)
        if set(results) != products:
            raise ValueError(f"{case_id}: every case must have results for the same products")
        known = set(expected)
        for product, result in results.items():
            if not isinstance(result, dict):
                raise ValueError(f"{case_id}: invalid result for {product}")
            issues = issue_ids(result.get("issues"))
            coverage = result.get("coverage")
            if coverage not in ("reviewed", "partial", "inconclusive"):
                raise ValueError(f"{case_id}: invalid coverage for {product}")
            observed = set(issues)
            totals = counters[product]
            totals["known_issues_identified"] += len(known & observed)
            totals["missed_known_issues"] += len(known - observed)
            totals["false_alarms"] += len(observed - known)
            totals["duplicate_observations"] += len(issues) - len(observed)
            totals["incomplete_cases_reported_reviewed"] += not complete and coverage == "reviewed"
            totals["partial_or_inconclusive_cases"] += coverage != "reviewed"
    for totals in counters.values():
        found = totals["known_issues_identified"]
        recall_total = found + totals["missed_known_issues"]
        precision_total = found + totals["false_alarms"]
        totals["recall"] = found / recall_total if recall_total else None
        totals["precision"] = found / precision_total if precision_total else None
    return {"cases": len(cases), "products": dict(counters)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args()
    try:
        result = score(json.loads(args.cases.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
