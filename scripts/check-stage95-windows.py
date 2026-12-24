"""Run Stage 9.5 acceptance with exact Windows executables and an initial manifest."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
TOOLS = runpy.run_path(str(ROOT / "scripts/evaluate-risk-windows-holdout.py"))
artifact, output, write_new, run_directory = (
    TOOLS[key] for key in ("artifact", "output", "write_new", "run_directory")
)


def build(folder, role, package, target, test=False):
    common = ["--locked", "--offline", "-j", "3", "--target-dir", str(ROOT / "target/release-validation"),
              "--message-format=json-render-diagnostics", "-p", package]
    if role == "gui-test":
        command = ["cargo", "test", "--no-run", *common]
    else:
        command = ["cargo", "rustc", "--release", *common, "--test" if test else "--bin", target,
                   "--", "--cfg", f"fortress_stage95_{folder.name.replace('-', '_')}"]
    log = folder / f"{role}.cargo.jsonl"
    with log.open("xb") as stdout, (folder / f"{role}.cargo.stderr.log").open("xb") as stderr:
        subprocess.run(command, cwd=ROOT, stdout=stdout, stderr=stderr, timeout=1200, check=True)
    rows = list(map(json.loads, log.read_text(encoding="utf-8").splitlines()))
    exact = [row for row in rows if row.get("reason") == "compiler-artifact" and row.get("executable")
             and row["target"]["name"] == target and row["profile"]["test"] == test]
    if len(exact) != 1 or not Path(exact[0]["target"]["src_path"]).is_relative_to(ROOT / "crates"):
        raise RuntimeError(f"Exact executable was not recorded in {log}")
    selected = exact[0]
    if selected["fresh"] and role != "gui-test":
        raise RuntimeError(f"Fresh compile was not recorded for {role}")
    binary = folder / f"{role}.exe"
    shutil.copyfile(selected["executable"], binary)
    return dict(artifact(binary), cargo_command=command, cargo_log=artifact(log), cached=selected["fresh"])


def run(folder, manifest, role, filter_name, environment):
    for target in (role, "service"):
        recorded = manifest["executables"][target]
        if artifact(Path(recorded["path"])) != {key: recorded[key] for key in ("path", "sha256")}:
            raise RuntimeError(f"Changed executable for {target}")
    binary = manifest["executables"][role]["path"]
    with (folder / f"{role}.log").open("xb") as log:
        return subprocess.run([binary, filter_name, "--ignored", "--nocapture", "--test-threads=1"],
                              cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=180).returncode


def main():
    if len(sys.argv) != 2 or os.name != "nt":
        raise SystemExit("Usage on Windows: python scripts/check-stage95-windows.py COMMIT")
    commit = output("git", "rev-parse", "--verify", f"{sys.argv[1]}^{{commit}}")
    status = output("git", "status", "--porcelain=v1", "--untracked-files=no")
    if status or output("git", "rev-parse", "HEAD") != commit:
        raise SystemExit("Check out the requested commit with a clean tracked tree.")
    folder = run_directory(ROOT / ".fortress-test" / "stage951", "windows-recovery")
    print(folder, flush=True)
    binaries = {
        "service": build(folder, "service", "fortress-service", "fortress-service"),
        "lifecycle": build(folder, "lifecycle", "fortress-service", "lifecycle", test=True),
        "gui": build(folder, "gui", "fortress-gui", "fortress-gui"),
        "gui-test": build(folder, "gui-test", "fortress-gui", "fortress-gui", test=True),
    }
    manifest = dict(commit=commit, tree=output("git", "rev-parse", "HEAD^{tree}"), tracked_status=status,
                    cargo_lock=artifact(ROOT / "Cargo.lock"), rustc=output("rustc", "-Vv"), executables=binaries,
                    fixture=artifact(ROOT / "crates/service/tests/lifecycle.rs"),
                    expected={"lifecycle": "Missing file restoration and verified damage copies pass SHA-256, originals and conflicting targets are preserved",
                              "gui-test": "Missing and damaged recovery policies in RU/EN and SHA-256 manual recovery pass"})
    write_new(folder / "manifest.json", manifest)
    scratch = folder / "tmp"
    scratch.mkdir()
    env = dict(os.environ, TEMP=str(scratch), TMP=str(scratch), FORTRESS_GUI_SETTINGS=str(folder / "gui-settings.json"),
               FORTRESS_GUI_TEST_SERVICE=binaries["service"]["path"], FORTRESS_TEST_SERVICE_BINARY=binaries["service"]["path"])
    codes = {"lifecycle": run(folder, manifest, "lifecycle", "stage95_native_", env),
             "gui-test": run(folder, manifest, "gui-test", "gui_controller_restores_one_file_and_verifies_sha256", env)}
    write_new(folder / "outcome.json", dict(codes=codes, manifest=artifact(folder / "manifest.json")))
    print(json.dumps(codes), flush=True)
    return max(codes.values())


if __name__ == "__main__":
    raise SystemExit(main())
