"""Verify the shipping CLI offline and optionally benchmark the pinned reference on macOS."""

import argparse
import csv
import io
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter


ROOT = Path(__file__).resolve().parents[1]
POLICY = "(version 1) (allow default) (deny network*)"
SANDBOX = ("/usr/bin/sandbox-exec", "-p", POLICY)
PARITY = "engine::tests::fixture_benchmark"
PARITY_PREFLIGHT = "engine::tests::supported_modes_match_pinned_upstream_before_cap"
PROOF = "proof::tests::prepare_offline_cli_fixture"
TRIALS = 7


def cargo_binary(*command, test):
    result = subprocess.run(
        ("cargo", *command, "--release", "--locked", "--message-format=json", "--bin", "dnstwist-rust"),
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("executable")
            and message["profile"]["test"] == test
            and message["target"]["name"] == "dnstwist-rust"
        ):
            return message["executable"]
    raise RuntimeError("Cargo did not report a Rust executable")


def isolated(*command, env=None, check=True):
    return subprocess.run(
        (*SANDBOX, *command), cwd=ROOT, env=env, check=check, text=True, capture_output=True
    )


def offline_check(binary, tests):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        state = root / "state"
        cli = (binary, "--state-dir", str(state))
        denied = isolated(*cli, "generate", "example.com", check=False)
        assert denied.returncode == 1 and not denied.stdout
        env = {**os.environ, "DNSTWIST_TEST_STATE_DIR": str(state)}
        isolated(tests, "--exact", PROOF, "--ignored", env=env)

        result = isolated(*cli, "generate", "example.com", "--format", "json")
        parsed = json.loads(result.stdout)
        names = {item["name"] for item in parsed["candidates"]}
        assert "exmple.com" in names and "example.com" not in names
        csv_output = isolated(*cli, "generate", "example.com", "--format", "csv").stdout
        assert names == {row["candidate"] for row in csv.DictReader(io.StringIO(csv_output))}

        evidence = root / "observations.json"
        evidence.write_text(json.dumps({"version": 1, "rows": [
            {"domain": "exmple.com", "source": "fixture", "kind": "registration",
             "status": "registered", "observed_at": 10},
            {"domain": "exmple.com", "source": "fixture", "kind": "ct",
             "status": "observed", "observed_at": 20},
        ]}))
        inspect = (*cli, "inspect", "example.com", "--evidence", str(evidence))
        report = json.loads(isolated(*inspect).stdout)
        found = next(item for item in report["candidates"] if item["name"] == "exmple.com")
        assert {item["kind"] for item in found["evidence"]} == {"ct", "registration"}
        for malformed in (
            '{"malformed": "fixture marker"}',
            '[1,[]]',
            '{"version":1,"rows":[["exmple.com","ct","fixture marker",1,"observed"]]}',
        ):
            evidence.write_text(malformed)
            denied = isolated(*inspect, check=False)
            assert denied.returncode == 1 and not denied.stdout and "fixture marker" not in denied.stderr
    print("Shipping CLI: verified scope, offline JSON/CSV generation and evidence inspection passed.", flush=True)


def measured(command, expected):
    started = perf_counter()
    result = subprocess.run(
        ("/usr/bin/time", "-l", *SANDBOX, *command),
        cwd=ROOT, check=True, text=True, capture_output=True,
    )
    elapsed = perf_counter() - started
    rss = re.search(r"^\s*(\d+) +maximum resident set size", result.stderr, re.M)
    assert rss is not None
    assert str(expected) == result.stdout.strip() or f"rows={expected}" in result.stdout.splitlines()
    return elapsed * 1000, int(rss[1]) / (1024 * 1024)


def benchmark(tests, source):
    reference = (sys.executable, str(ROOT / "tools/reference.py"), str(source))
    golden = (ROOT / "tests/fixtures/parity.tsv").read_text()
    if isolated(*reference).stdout != golden:
        raise SystemExit("Non-comparable: reference output identities differ from the fixture")
    rust_check = isolated(tests, "--exact", PARITY_PREFLIGHT).stdout
    assert "1 passed; 0 failed" in rust_check
    expected = sum(int(line.split("\t")[2]) for line in golden.splitlines()) * 100
    rust = (tests, "--exact", PARITY, "--ignored", "--nocapture")
    commands = {"Python": (*reference, "--bench"), "Rust": rust}
    for command in commands.values():
        measured(command, expected)
    samples = {name: [] for name in commands}
    for index in range(TRIALS):
        order = list(commands) if index % 2 == 0 else list(reversed(commands))
        for name in order:
            samples[name].append(measured(commands[name], expected))

    print(f"{expected} per-mode candidate identities per trial; {TRIALS} trials per implementation.")
    print("Includes startup, generation, canonicalization and signatures; excludes enrollment and CLI serialization.")
    for name, values in samples.items():
        wall, rss = zip(*values)
        print(f"{name}: median {statistics.median(wall):.1f} ms, peak RSS {statistics.median(rss):.2f} MiB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, help="pinned upstream Python source to benchmark")
    args = parser.parse_args()
    if sys.platform != "darwin" or not Path(SANDBOX[0]).is_file():
        raise SystemExit("This process-level check requires macOS sandbox-exec and time -l")
    binary = cargo_binary("build", test=False)
    tests = cargo_binary("test", "--no-run", test=True)
    offline_check(binary, tests)
    if args.upstream:
        benchmark(tests, args.upstream.resolve())


if __name__ == "__main__":
    main()
