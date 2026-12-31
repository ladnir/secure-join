#!/usr/bin/env python3
"""Repeat an independently observed million-key two-party trial on a calibrated WSL2 link."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import uuid

from grid import save
from run_paper_benchmarks import timed_trial
from clock_tools import host_state, observe
from check_native import check

HERE = Path(__file__).resolve().parent


def capture(exe, out, digest, profile, method, seed):
    dest = out / f"{profile}-{method}-{seed}.json"
    if dest.exists():
        raise FileExistsError(dest)
    opts = ["--observe-phases", "--pool-threads", "2", "--method", method, "--n", "1048576", "--m", "1048576", "--bits", "32", "--seed", str(seed),
            "--concurrency", "2", "--noise", "stationary", "--batch-size", "1048576", "--shuffle-schedule", "pipelined"]
    if method == "logstar":
        opts += ["--block", "4"]
    run_id = uuid.uuid4().hex
    rec = dict(executable=str(exe), executable_sha256=digest, seed=seed, method=method, profile=profile,
               run_id=run_id, command=[str(exe), "-bench", "-merge", *opts], host_before=host_state())
    with observe(run_id, rec):
        rec["rows"], _ = timed_trial(exe, opts, profile, 1200)
    rec["host_after"] = host_state(rec["host_before"]["utc"])
    save(dest.with_suffix(".raw.json"), rec)
    reference = json.loads((HERE / "native-control" / f"{method}-1000.json").read_text())
    fields = ("method", "m", "n", "key_bits", "padded_ands", "online_round_bound", "online_sent_bytes",
              "offline_sent_bytes", "noise_mode", "shuffle_schedule", "batch_size")
    expected = {r["party"]: tuple(r[k] for k in fields) for r in reference["rows"]}
    for row in rec["rows"]:
        if tuple(row[k] for k in fields) != expected[row["party"]] or row["seed"] != seed:
            raise ValueError("Circuit, communication or protocol differs from the original capture")
    rec["times"] = check(rec, digest)
    save(dest, rec)
    print(profile, method, *(round(rec["times"][phase]["host_qpc_mid_s"], 3) for phase in ("offline","online","total")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--profile", choices=["wan", "lan"], default="wan")
    parser.add_argument("--seed", type=int, default=1000)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    exe = args.exe.resolve(strict=True)
    sha = hashlib.sha256(exe.read_bytes()).hexdigest()
    for method in (("logstar","batcher") if args.seed % 2 == 0 else ("batcher","logstar")):
        capture(exe, args.out, sha, args.profile, method, args.seed)
