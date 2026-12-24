"""Build two committed Windows releases and run one frozen, paired NTFS holdout."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parent.parent
CORPUS = Path("crates/service/tests/lifecycle/risk_holdout.rs")
HARNESS = Path("crates/service/tests/lifecycle/risk_windows.rs")
TEST = "profile::risk_windows::risk_holdout::stage912_windows_holdout"
PREFIX = "RISK_912_HOLDOUT="


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True, encoding="utf-8").strip()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(path):
    return dict(path=str(path.resolve()), sha256=sha(path))


def write_new(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def run_directory(parent, purpose):
    parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    for sequence in range(1, 1000):
        path = parent / f"{purpose}-{stamp}-{sequence:03}"
        try:
            path.mkdir()
        except FileExistsError:
            continue
        return path
    raise FileExistsError(f"No unused {purpose} directory at {stamp}")


def source(root, role, ref):
    commit = output("git", "rev-parse", "--verify", f"{ref}^{{commit}}")
    checkout = root / f"{role}-source"
    checkout.mkdir()
    archive = root / f"{role}.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", str(archive), commit], cwd=ROOT, check=True)
    with tarfile.open(archive, "r") as tree:
        tree.extractall(checkout, filter="data")
    return checkout, dict(
        commit=commit, tree=output("git", "rev-parse", f"{commit}^{{tree}}"),
        source=str(checkout), working_tree="unmodified git archive", archive=artifact(archive),
        lock=artifact(checkout / "Cargo.lock"),
    )


def build(root, checkout, target, role, test=False):
    cmd = ["cargo", "test" if test else "build", "--release", "--locked", "--offline",
           "--target-dir", str(target), "--message-format=json-render-diagnostics", "-j", "2",
           "-p", "fortress-service"]
    cmd += ["--test", "lifecycle", "--no-run"] if test else ["--bin", "fortress-service"]
    messages = root / f"{role}.cargo.jsonl"
    errors = root / f"{role}.cargo.stderr.log"
    print(f"Building {role}", flush=True)
    with messages.open("xb") as stdout, errors.open("xb") as stderr:
        result = subprocess.run(cmd, cwd=checkout, stdout=stdout, stderr=stderr, timeout=1200)
    if result.returncode:
        raise RuntimeError(f"{role}: cargo exited {result.returncode}. See {errors} and {messages}")
    target_name = "lifecycle" if test else "fortress-service"
    matches = []
    for line in messages.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if (event.get("reason") == "compiler-artifact" and event["target"]["name"] == target_name
                and event.get("executable") and event["profile"]["test"] == test):
            matches.append(event)
    if len(matches) != 1:
        raise RuntimeError(f"{role}: expected one Cargo executable, found {matches}")
    selected = matches[0]
    if selected["fresh"] or not Path(selected["target"]["src_path"]).is_relative_to(checkout):
        raise RuntimeError(f"{role}: Cargo did not compile the executable from the requested checkout")
    executable = Path(selected["executable"])
    binary = root / f"{role}.exe"
    shutil.copyfile(executable, binary)
    return dict(artifact(binary), cargo_path=str(executable), cargo_command=cmd, cargo_log=artifact(messages))


def load_rows(log, expected):
    rows = [json.loads(line.partition(PREFIX)[2]) for line in log.read_text(encoding="utf-8").splitlines()
            if PREFIX in line]
    if [(row["case"], row["positive"]) for row in rows] != list(expected.items()):
        raise ValueError(f"Incomplete or different case order or labels in {log}")
    return rows


def metrics(rows):
    tp = sum(row["positive"] and row["detected"] for row in rows)
    tn = sum(not row["positive"] and not row["detected"] for row in rows)
    fp = sum(not row["positive"] and row["detected"] for row in rows)
    fn = sum(row["positive"] and not row["detected"] for row in rows)
    delays = [row["delay_ms"] for row in rows if row["positive"] and row["detected"]]

    def rate(numerator, denominator):
        return dict(numerator=numerator, denominator=denominator,
                    value=numerator / denominator if denominator else None)

    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=rate(tp, tp + fp), recall=rate(tp, tp + fn),
                fpr=rate(fp, fp + tn), f1=rate(2 * tp, 2 * tp + fp + fn), tp_delay_ms=sorted(delays),
                median_ms=statistics.median(delays) if delays else None)


def run(root, checkout, manifest, role):
    scratch = checkout / ".fortress-test" / "stage912-holdout" / role
    scratch.mkdir(parents=True)
    exe = manifest[role]["service"]
    test = manifest["test"]
    compact = manifest["compact"]
    for item in [exe, test, compact, manifest["corpus"], manifest["harness"]]:
        if sha(Path(item["path"])) != item["sha256"]:
            raise ValueError(f"Changed after manifest creation: {item['path']}")
    env = dict(os.environ, TEMP=str(scratch), TMP=str(scratch),
               FORTRESS_TEST_SERVICE_BINARY=exe["path"], FORTRESS_TEST_COMPACT_BINARY=compact["path"])
    log = root / f"{role}.log"
    print(f"Running {role}", flush=True)
    with log.open("xb") as stream:
        result = subprocess.run(manifest["test_command"], cwd=checkout, env=env, stdout=stream,
                                stderr=subprocess.STDOUT, timeout=240)
    if result.returncode:
        raise RuntimeError(f"{role}: test exited {result.returncode}. See {log}")
    return load_rows(log, manifest["expected"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="1ec70b8")
    parser.add_argument("--candidate", required=True, help="Commit containing the frozen corpus")
    parser.add_argument("--target-dir", default="target/stage912-holdout", help="Parent for fresh per-build Cargo targets")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Run on Windows with a local NTFS workspace.")
    worktree = output("git", "status", "--porcelain=v1", "--untracked-files=no")
    if worktree:
        parser.error("Commit tracked changes before running the holdout.")
    root = run_directory(ROOT / ".fortress-test" / "stage912-holdout", "windows-holdout")
    target = (ROOT / args.target_dir / root.name).resolve()
    print(root, flush=True)
    baseline, left = source(root, "baseline", args.baseline)
    candidate, right = source(root, "candidate", args.candidate)
    compact = Path(os.environ["SystemRoot"]) / "System32" / "compact.exe"
    expected = {name: label == "true" for name, label in re.findall(
        r'name: "([^"\n]+)",\s*positive: (true|false),', (candidate / CORPUS).read_text(encoding="utf-8"))}
    if set(expected.values()) != {True, False}:
        raise ValueError("The frozen holdout requires both classes.")
    left["service"] = build(root, baseline, target / "baseline", "baseline-service")
    right["service"] = build(root, candidate, target / "candidate", "candidate-service")
    test = build(root, candidate, target / "candidate", "lifecycle-test", test=True)
    manifest = dict(baseline=left, candidate=right, test=test, expected=expected,
                    corpus=artifact(candidate / CORPUS), harness=artifact(candidate / HARNESS),
                    runner=artifact(Path(__file__).resolve()), compact=artifact(compact),
                    cargo=output("cargo", "--version", "--verbose"), rustc=output("rustc", "-Vv"),
                    workspace_head=output("git", "rev-parse", "HEAD"), tracked_status=worktree,
                    untracked_count=len(output("git", "ls-files", "--others", "--exclude-standard").splitlines()),
                    test_command=[test["path"], TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1"],
                    measurement="Scenario launch until the first IPC reply reporting an incident candidate")
    manifest_path = root / "manifest.json"
    write_new(manifest_path, manifest)
    manifest_hash = sha(manifest_path)
    reports = {role: metrics(run(root, candidate, manifest, role)) for role in ("baseline", "candidate")}
    if sha(manifest_path) != manifest_hash:
        raise ValueError("The initial manifest changed during the test.")
    write_new(root / "summary.json", dict(manifest_sha256=manifest_hash, **reports))
    print(json.dumps(reports, indent=2), flush=True)


if __name__ == "__main__":
    main()
