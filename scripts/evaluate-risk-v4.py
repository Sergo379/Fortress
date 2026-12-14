"""Summarize frozen Risk Engine v4 release replays emitted by Cargo tests."""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import random
import statistics

# The frozen Windows set also included pure rename, removal and zero-fill
# stress cases with the same operation sequence as a development/validation
# workload. The workflow-disjoint report excludes those repeats as a group.
WINDOWS_REPEATED_WORKFLOWS = {
    "relabel-older-spreadsheets", "authorized-purge-with-no-observable-purpose",
    "unintended-purge-with-same-observations", "reports-lost-from-tiny-inventory",
    "widespread-empty-index-records", "near-complete-project-directory-loss",
}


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


def native_summary(rows):
    counts = matrix(rows)
    return {
        "scenarios": len(rows), "matrix": counts, "rates": rates(counts),
        "delay_ms": describe([row["delay_ms"] for row in rows
                              if row["positive"] and row["detected"]]),
        "uncertain_without_detection": sum(row["investigation"] and not row["detected"] for row in rows),
        "false_positives": [row["case"] for row in rows if row["detected"] and not row["positive"]],
        "false_negatives": [row["case"] for row in rows if row["positive"] and not row["detected"]],
        "native_gaps": sum(row["watcher"]["native_gaps"] for row in rows),
        "watcher_dropped": sum(row["watcher"]["dropped"] for row in rows),
    }


def replay_rows(path, prefix):
    return [json.loads(line.split(prefix, 1)[1]) for line in
            path.read_text(encoding="utf-8-sig").splitlines() if prefix in line]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replay", type=Path, help="stdout of one release stage91_* test")
    parser.add_argument("--windows-baseline", type=Path,
                        help="compare a paired 9.1.2 Windows replay with this baseline")
    parser.add_argument("--workflow-disjoint", action="store_true",
                        help="also exclude repeated operation sequences from a Windows final replay")
    args = parser.parse_args()
    if args.windows_baseline is not None:
        prefix = "RISK_912_NATIVE="
        baseline = replay_rows(args.windows_baseline, prefix)
        candidate = replay_rows(args.replay, prefix)
        labels = [{row["case"]: row["positive"] for row in run} for run in (baseline, candidate)]
        if (len(baseline) not in (4, 16) or len(labels[0]) != len(baseline)
                or len(labels[1]) != len(candidate) or labels[0] != labels[1]):
            parser.error("expected complete paired Windows replays with matching unique labels")
        if args.workflow_disjoint:
            if len(baseline) != 16 or not WINDOWS_REPEATED_WORKFLOWS <= labels[0].keys():
                parser.error("workflow-disjoint reporting requires the frozen Windows final replay")
            baseline = [row for row in baseline if row["case"] not in WINDOWS_REPEATED_WORKFLOWS]
            candidate = [row for row in candidate if row["case"] not in WINDOWS_REPEATED_WORKFLOWS]
        print(json.dumps({"baseline": native_summary(baseline),
                          "candidate": native_summary(candidate)}, indent=2))
        return
    if args.workflow_disjoint:
        parser.error("workflow-disjoint reporting requires --windows-baseline")
    rows = replay_rows(args.replay, "RISK_V4_ROW=")
    if len(rows) not in (260, 100, 160) or len({row["case"] for row in rows}) != len(rows):
        parser.error("expected one complete replay with unique identifiers")
    print(json.dumps(summary(rows), indent=2))


if __name__ == "__main__":
    main()
