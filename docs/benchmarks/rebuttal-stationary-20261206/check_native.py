#!/usr/bin/env python3
"""Recompute the original four rebuttal observations from endpoint markers and the native clock."""
import json
from pathlib import Path
import statistics

HERE = Path(__file__).resolve().parent
from clock_tools import BOUNDARY_LIMIT, HOOK_LIMIT, HOOK_SUM_LIMIT, add, max_phases, window


def check(capture, executable=None):
    run_id = capture["run_id"]
    native = capture["windows_qpc"]
    expected = {"before_generator_init", "after_generator_init", "offline_boundary",
                "after_correlation_flush", "online_begin", "online_end"}
    hz = native["frequency"]
    if hz <= 0 or len(native["boundaries"]) != 12 or {r["party"] for r in capture["rows"]} != {0, 1}:
        raise ValueError("Incomplete native capture")
    binary = capture.get("binary_sha256", capture.get("executable_sha256"))
    if executable and binary != executable:
        raise ValueError("Unexpected executable")
    if any(capture[p]["ac"] != "Online" for p in ("host_before", "host_after")) or capture["host_after"]["power_events"]:
        raise ValueError("Host power interruption")
    parties = []
    for r in capture["rows"]:
        settings = (r["m"], r["n"], r["key_bits"], r["worker_pool_threads"], r["os_threads"],
                    r["noise_mode"], r["shuffle_schedule"], r["batch_size"], r["correlation_concurrency"])
        if settings != (1 << 20, 1 << 20, 32, 2, 3, "stationary", "pipelined", 1 << 20, 2):
            raise ValueError("Different execution settings")
        if not (r["verified"] and r["cold_session"] and r["real_crypto"]) or r.get("refills", 0):
            raise ValueError("Invalid execution")
        trace = r["phase_profile"]
        if trace["run_id"] != run_id or {e["name"] for e in trace["events"]} != expected:
            raise ValueError("Invalid phase markers")
        events = {e["name"]: e for e in trace["events"]}
        for seq, event in enumerate(trace["events"]):
            key = f"{run_id}.p{r['party']}.s{seq}.{event['name']}"
            if event["key"] != key:
                raise ValueError("Unexpected observer marker identity")
            lo, hi = native["boundaries"][key]
            if not (native["start_qpc"] <= lo <= hi <= native["end_qpc"]
                    and (hi-lo) / hz < BOUNDARY_LIMIT and event["hook_raw_ns"] / 1e9 < HOOK_LIMIT):
                raise ValueError("Unreliable phase marker")
        if sum(e["hook_raw_ns"] for e in events.values()) / 1e9 > HOOK_SUM_LIMIT:
            raise ValueError("Observer overhead exceeded")
        def w(a, b):
            return window(events[a], events[b], native["boundaries"], hz)
        pre = add(w("before_generator_init", "after_generator_init"), w("offline_boundary", "after_correlation_flush"))
        online = w("online_begin", "online_end")
        parties.append(dict(windows=dict(offline=pre, online=online)))
    times = {key: max_phases(parties, key) for key in ("offline", "online")}
    times["total"] = add(times["offline"], times["online"])
    for row in times.values():
        if not row["host_qpc_lower_s"] <= row["guest_raw_s"] <= row["host_qpc_upper_s"]:
            raise ValueError("Raw clock outside independent phase interval")
    return times


if __name__ == "__main__":
    root = HERE / "native-control"
    anchor = json.loads((root / "build.json").read_text())["sha256"]
    for method in ("logstar", "batcher"):
        pre = []
        for seed in (1000, 1001):
            capture = json.loads((root / f"{method}-{seed}.json").read_text())
            if any(r["method"] != method or r["seed"] != seed for r in capture["rows"]):
                raise ValueError("Protocol or public seed differs from the capture name")
            times = check(capture, anchor)
            pre.append(times["offline"]["host_qpc_mid_s"])
            print(seed, method, *(f"{times[q]['host_qpc_mid_s']:.3f}" for q in ("offline", "online", "total")))
        print(f"{method} mean preprocessing: {statistics.mean(pre):.3f} s")
