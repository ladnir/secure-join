"""Collect the frozen six-protocol paper grid with stationary SPIN and the dedicated TCP pool."""
import argparse
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = next(p for p in Path(__file__).resolve().parents if (p / "scripts/run_paper_benchmarks.py").is_file())
sys.path.insert(0, str(REPO / "scripts"))
from clock_tools import calibration, host_state, windows_clock
from run_paper_benchmarks import configurations, PUBLISHED_PARAMS, timed_trial
from summarize_paper_benchmarks import check_spin_times, summarize
N = 1 << 20

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def save(path, data):
    tmp = path.with_suffix(".temporary")
    tmp.write_text(json.dumps(data, separators=(",", ":")) + "\n")
    tmp.replace(path)

def cases():
    params = json.loads(PUBLISHED_PARAMS.read_text())
    configs = list(configurations(params, "stationary", N, "pipelined"))
    jobs = []
    for profile in ("lan","wan","local","audit"):
        for exp in range(8,21):
            cfgs = [c for c in configs if c["n"] == 1 << exp]
            for repeat in range(1 if profile == "audit" or exp > 16 else 3):
                order = cfgs[repeat:] + cfgs[:repeat]
                if repeat % 2:
                    order.reverse()
                for cfg in order:
                    jobs.append((profile,cfg,repeat))
    def priority(job):
        profile, cfg, repeat = job
        if cfg["n"] == N and cfg["shape"] == "balanced" and cfg["method"] in ("batcher","logstar") and profile in ("wan","lan"):
            return 0
        if cfg["n"] == N and cfg["method"] == "median" and profile == "local":
            return 1
        if cfg["n"] == N:
            return 2
        if profile == "audit":
            return 3
        return 4
    return sorted(jobs, key=priority)

def aggregate(out):
    raw = out / "measurements.jsonl"
    trials = sorted((out / "trials").glob("*.json"))
    if trials:
        if len(trials) != 1060:
            raise ValueError(f"Expected 1060 finished trials, found {len(trials)}")
        manifest = json.loads((out / "manifest.json").read_text())
        tmp = raw.with_suffix(".temporary")
        with tmp.open("w") as stream:
            print(json.dumps(manifest["environment"]), file=stream)
            for path in trials:
                for row in json.loads(path.read_text())["rows"]:
                    print(json.dumps(row), file=stream)
        tmp.replace(raw)
    elif not raw.is_file():
        raise FileNotFoundError("Pass a finished run or the published raw measurements")
    costs = []
    table = summarize([raw], complete=True, parameters=PUBLISHED_PARAMS, pooled_out=costs,require_spin=True)
    for name,rows in [("all-results",table),("protocol-costs",costs)]:
        path = out/(name + ".csv")
        tmp = path.with_suffix(".temporary")
        with tmp.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        tmp.replace(path)
    print("Verified 930 timed trials, 130 round audits and", len(table), "timed cells", flush=True)

def capture(exe, digest, job, now, hz):
    profile, cfg, repeat = job
    transport = "local" if profile == "audit" else profile
    workers = 0 if transport == "local" else 2
    opts = [*cfg["options"],"--pool-threads",str(workers),"--seed",str(1000+repeat)]
    if profile == "audit":
        opts.append("--audit-rounds")
    start = now()
    raw0 = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    rows,_ = timed_trial(exe, opts, transport, 7200)
    elapsed = (time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)-raw0)/1e9
    end = now()
    outer = ((end["qpc_lo"] + end["qpc_hi"]) - (start["qpc_lo"] + start["qpc_hi"]))/(2*hz)
    if abs(outer-elapsed) > max(.2,outer*.005):
        raise ValueError(f"Native QPC {outer:.4f} s and Linux raw {elapsed:.4f} s disagree")
    trial_id = uuid.uuid4().hex
    assert sorted(r["party"] for r in rows) == ([-1] if transport=="local" else [0,1])
    for row in rows:
        expected = dict(method=cfg["method"], n=cfg["n"], m=cfg["m"], seed=1000+repeat, key_bits=32,
                        os_threads=1+workers, worker_pool_threads=workers, phase_clock="CLOCK_MONOTONIC_RAW",
                        noise_mode="stationary", batch_size=N, real_crypto=True, verified=True, cold_session=True,
                        correlation_backend="spin", correlation_concurrency=2, shuffle_schedule="pipelined",
                        transport_revision="separate-streams",type="round_audit" if profile=="audit" else "benchmark")
        for field,value in expected.items():
            if row.get(field)!=value:
                raise ValueError(f"{field} was {row.get(field)!r}, expected {value!r}")
        if row.get("refills",0) or row["memory_samples"] < 1:
            raise ValueError("Invalid memory samples or depleted quicksort reserve")
        if row["peak_sampled_swap_kib"] and profile!="audit":
            raise ValueError(f"Timed endpoint swapped {row['peak_sampled_swap_kib']} KiB")
        if profile=="audit":
            assert 0 < row["online_rounds_measured"] <= row["online_round_bound"] and row["offline_rounds"] > 0
            row["audit_paging_allowed"] = bool(row["peak_sampled_swap_kib"])
        check_spin_times(row)
        row.update(shape=cfg["shape"],profile=transport,repeat=repeat,trial_id=trial_id,executable_sha256=digest,
                   command=[str(exe), "-bench", "-merge", *opts],utc=end["utc"])
    return dict(rows=rows, start=start,end=end, windows_qpc_frequency=hz, guest_raw_outer_s=elapsed, windows_qpc_outer_s=outer)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--aggregate",action="store_true")
    parser.add_argument("--limit",type=int)
    args = parser.parse_args()
    out = args.out.resolve()
    if args.aggregate:
        aggregate(out)
        return
    if args.exe is None:
        parser.error("--exe is required for collection")
    exe = args.exe.resolve(strict=True)
    digest = sha(exe)
    if args.sha256 and digest!=args.sha256:
        raise ValueError("Unexpected benchmark executable")
    out.mkdir(parents=True,exist_ok=True)
    trial_dir = out/"trials"
    trial_dir.mkdir(exist_ok=True)
    jobs = cases()
    assert len(jobs)==1060 and sum(p=="audit" for p,_,_ in jobs)==130
    settings = dict(correlation_backend="spin",noise_mode="stationary",batch_size=N,cold_session=True,
                    shuffle_schedule="pipelined", network_pool_threads=2, local_pool_threads=0, phase_clock="CLOCK_MONOTONIC_RAW",
                    executable_sha256=digest,parameters_sha256=sha(PUBLISHED_PARAMS))
    session = uuid.uuid4().hex
    print("Calibrating links",flush=True)
    link = calibration(out)
    with windows_clock() as (boot,hz,now):
        env = dict(type="environment", **settings, platform=platform.platform(),local_threads=1,tcp_threads_per_party=3,trials=3,
                   large_trials=1,large_from_exp=17,parameters=str(PUBLISHED_PARAMS),runtime=str(exe))
        manifest = out/"manifest.json"
        if manifest.exists():
            m = json.loads(manifest.read_text())
            assert m["environment"]==env, "New executable/configuration needs a separate output directory"
        else:
            m = dict(environment=env, sessions=[])
        m["sessions"].append(dict(id=session, windows_boot_utc=boot, windows_qpc_frequency=hz,
            linux_boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            meminfo=Path("/proc/meminfo").read_text(), cpu_model=next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")),
            calibration=link, driver_sha256=sha(Path(__file__)),started=now()))
        save(manifest,m)
        pending=[]
        def accept():
            if not pending: return
            state=host_state(pending[0][1]["start"]["utc"])
            if state["ac"]!="Online" or state["power_events"]:
                for path, data in pending:
                    data["power_rejection"]=state
                    save(out/(path.stem + "-rejected-" + session + ".json"),data)
                raise ValueError("Host power interruption; repeat unpublished trials.")
            for path,data in pending:
                data["windows_power_check"]=state
                save(path,data)
            pending.clear()
        if host_state()["ac"]!="Online":
            raise ValueError("Benchmark host is off AC power")
        done=0
        try:
            for index,job in enumerate(jobs,1):
                profile,cfg,repeat=job
                name=f"{index:04}-{profile}-{cfg['shape']}-{cfg['method']}-{cfg['n']}-{repeat}"
                path=trial_dir/(name+".json")
                if path.exists(): continue
                print("START",name,flush=True)
                data=capture(exe,digest,job,now,hz)
                data["session"]=session
                pending.append((path,data))
                done+=1
                rows=data["rows"]
                print("DONE", name, "off/on", round(max(r["offline_ms"] for r in rows)/1000,3),
                      round(max(r["online_ms"] for r in rows)/1000,3), flush=True)
                if len(pending)>=16 or data["guest_raw_outer_s"]>25 or index<=30: accept()
                if args.limit and done>=args.limit: break
        finally:
            accept()
        print("Collection complete for current invocation.", flush=True)
if __name__=="__main__":
    main()
