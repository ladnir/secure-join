"""Qualify local, audited, and two-process TCP execution before taking paper timings."""
import sys
import argparse
import os
from pathlib import Path
from grid import N, PUBLISHED_PARAMS, sha, save, configurations
from benchmark_logstar import trial
import json

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe",required=True,type=Path)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--out",required=True,type=Path)
    args=parser.parse_args()
    digest=sha(args.exe)
    assert digest==args.sha256
    params=json.loads(PUBLISHED_PARAMS.read_text())
    tested=set()
    results=[]
    for cfg in configurations(params,"stationary",N,"pipelined"):
        method=cfg["method"]
        if method in tested: continue
        tested.add(method)
        observations=[]
        for profile,audit in [("local",False),("local",True),("tcp",False)]:
            pool=0 if profile=="local" else 2
            opts=[*cfg["options"],"--pool-threads",str(pool),"--seed","1000"]
            if audit: opts.append("--audit-rounds")
            rows=trial(args.exe,opts,profile,150,mode="merge")
            assert all(r["verified"] and r["real_crypto"] and r["cold_session"] and not r["peak_sampled_swap_kib"] and
                r["phase_clock"]=="CLOCK_MONOTONIC_RAW" and r["os_threads"]==1+pool and r["worker_pool_threads"]==pool and
                r["batch_size"]==N and r["noise_mode"]=="stationary" and not r.get("refills",0) for r in rows)
            assert sorted(r["party"] for r in rows)==([-1] if pool==0 else [0,1])
            observations.append(sum(r["online_sent_bytes"] for r in rows))
            results.append(dict(executable_sha256=digest,profile=profile,options=opts,rows=rows))
        if method!="quick": assert len(set(observations))==1,(method,observations)
        print("Validated",method,flush=True)
    assert len(tested)==6
    save(args.out/"validation.json",results)
if __name__=="__main__": main()
