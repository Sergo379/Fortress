"""Summarize frozen Risk Engine v4 release replays emitted by Cargo tests."""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import random
import statistics


def matrix(rows):
    counts = dict(tp=0, tn=0, fp=0, fn=0)
    for row in rows:
        if row["positive"]:
            counts["tp" if row["detected"] else "fn"] += 1
        else:
            counts["fp" if row["detected"] else "tn"] += 1
    return counts


def fraction(num, den):
    return num / den if den else None


def rates(counts):
    tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))
    return {
        "precision": fraction(tp, tp + fp),
        "recall": fraction(tp, tp + fn),
        "fpr": fraction(fp, fp + tn),
        "f1": fraction(2 * tp, 2 * tp + fp + fn),
    }


def percentile(values, quantile):
    return sorted(values)[max(0, math.ceil(quantile * len(values)) - 1)]


def describe(values):
    if not values:
        return None
    return {
        "n": len(values),
        "median": statistics.median(values),
        "p95": percentile(values, 0.95),
        "max": max(values),
    }


def wilson(num, den):
    if den == 0:
        return None
    z = 1.959963984540054
    p = num / den
    scale = 1 + z * z / den
    centre = (p + z * z / (2 * den)) / scale
    half = (z / scale) * math.sqrt(p * (1 - p) / den + z * z / (4 * den * den))
    return [max(0.0, centre - half), min(1.0, centre + half)]


def bootstrap(rows):
    clusters = defaultdict(list)
    for row in rows:
        key = "paired_ambiguity" if row["ambiguous"] else row["workflow"]
        clusters[key].append(row)
    strata = defaultdict(list)
    for members in clusters.values():
        composition = tuple(sorted({row["positive"] for row in members}))
        strata[composition].append(matrix(members))
    rng = random.Random(9104)
    distributions = defaultdict(list)
    for _ in range(5000):
        sums = dict(tp=0, tn=0, fp=0, fn=0)
        for cohort in strata.values():
            for sample in rng.choices(cohort, k=len(cohort)):
                for key, count in sample.items():
                    sums[key] += count
        for name, value in rates(sums).items():
            if value is not None:
                distributions[name].append(value)
    return {name: [percentile(values, 0.025), percentile(values, 0.975)]
            for name, values in distributions.items()}


def summary(rows):
    counts = matrix(rows)
    tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))
    detections = [row for row in rows if row["positive"] and row["detected"]]
    families = defaultdict(list)
    for row in rows:
        families[row["family"]].append(row)
    return {
        "scenarios": len(rows),
        "matrix": counts,
        "rates": rates(counts),
        "wilson_95_per_trace": {"precision": wilson(tp, tp + fp),
                                 "recall": wilson(tp, tp + fn), "fpr": wilson(fp, fp + tn)},
        "resampled_workflow_95": bootstrap(rows),
        "delay_ms": describe([row["delay_ms"] for row in detections]),
        "delay_ms_short": describe([row["delay_ms"] for row in detections if row["duration_ms"] <= 10_000]),
        "delay_ms_long": describe([row["delay_ms"] for row in detections if row["duration_ms"] > 10_000]),
        "affected_at_detection": describe([row["affected_at_detection"] for row in detections]),
        "gap_matrix": matrix([row for row in rows if row["observation_gap"]]),
        "label_ambiguous": matrix(families.get("ambiguity", [])),
        "unregistered_review_or_gap": sum(not row["detected"] and
            (row["analysis_requested"] or row["observation_gap"]) for row in rows),
        "sample_bytes": sum(row["sample_bytes"] for row in rows),
        "families": {name: matrix(members) for name, members in sorted(families.items())},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replay", type=Path, help="stdout of one release stage91_* test")
    args = parser.parse_args()
    prefix = "RISK_V4_ROW="
    rows = [json.loads(line.split(prefix, 1)[1]) for line in
            args.replay.read_text(encoding="utf-8-sig").splitlines() if prefix in line]
    if len(rows) not in (260, 100, 160) or len({row["case"] for row in rows}) != len(rows):
        parser.error("expected one complete replay with unique identifiers")
    print(json.dumps(summary(rows), indent=2))


if __name__ == "__main__":
    main()
