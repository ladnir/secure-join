"""Calibrate emulated links and independently observe WSL benchmark clocks."""
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "scripts"))
from benchmark_logstar import PROFILES

POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
OBS = HERE / "observe_windows_events.ps1"
BOUNDARY_LIMIT = 0.050
HOOK_LIMIT = 0.125
HOOK_SUM_LIMIT = 0.500



def host_state(since=None):
    # Windows and WSL wall clocks may be corrected independently.
    start = "" if since is None else datetime.datetime.fromisoformat(since).isoformat()
    script = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$now = [datetimeoffset]::UtcNow
$since = 'START_UTC'
$events = @()
if ($since) {
    $from = [datetimeoffset]::Parse($since).UtcDateTime
    foreach ($provider in @('Microsoft-Windows-Kernel-Power','Microsoft-Windows-Power-Troubleshooter')) {
        $ids = if ($provider -eq 'Microsoft-Windows-Kernel-Power') { @(42,107,506,507) } else { @(1) }
        $filter = @{LogName='System'; ProviderName=$provider; Id=$ids; StartTime=$from; EndTime=$now.UtcDateTime}
        try {
            $events += @(Get-WinEvent -FilterHashtable $filter | ForEach-Object { @{
                utc=$_.TimeCreated.ToUniversalTime().ToString('o'); provider=$_.ProviderName; id=$_.Id
            } })
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
    }
}
@{utc=$now.ToString('o'); ac=[System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus.ToString();
  power_events=@($events)} | ConvertTo-Json -Compress -Depth 4
""".replace("START_UTC", start)
    powershell = POWERSHELL
    output = subprocess.check_output([powershell, "-NoProfile", "-NonInteractive", "-Command", script], text=True)
    return json.loads(output)


def utc(value):
    return datetime.datetime.fromisoformat(value).astimezone(datetime.timezone.utc)


@contextlib.contextmanager
def windows_clock():
    # Keep one idle Windows process to timestamp trial boundaries with the host's
    # clock. Event-log queries run between groups, never during a timed trial.
    code = ("$ErrorActionPreference='Stop'; "
            "[Console]::WriteLine((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')); "
            "[Console]::WriteLine([Diagnostics.Stopwatch]::Frequency); "
            "while ($null -ne [Console]::ReadLine()) { "
            "$a=[Diagnostics.Stopwatch]::GetTimestamp(); $u=[datetime]::UtcNow.ToString('o'); "
            "$b=[Diagnostics.Stopwatch]::GetTimestamp(); [Console]::WriteLine(('{0},{1},{2}' -f $a,$u,$b)) }")
    proc = subprocess.Popen([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", code],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        boot = proc.stdout.readline().strip()
        utc(boot)
        frequency = int(proc.stdout.readline().strip())
        if frequency <= 0:
            raise ValueError("Invalid native Windows QPC frequency")
        def now():
            proc.stdin.write("time\n")
            proc.stdin.flush()
            lo, stamp, hi = proc.stdout.readline().strip().split(",")
            utc(stamp)
            if int(hi) < int(lo):
                raise ValueError("Native Windows QPC went backwards")
            return {"utc": stamp, "qpc_lo": int(lo), "qpc_hi": int(hi)}
        yield boot, frequency, now
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def calibration(out):
    target = out / "calibration.jsonl"
    if not target.exists():
        temp = out / ("calibration-" + uuid.uuid4().hex + ".jsonl")
        subprocess.run([sys.executable, str(REPO / "scripts/calibrate_logstar_network.py"),
                        "--profiles", "lan,wan", "--trials", "2", "--output", str(temp)], check=True)
        temp.replace(target)
    rows = [json.loads(line) for line in target.read_text().splitlines()]
    stats = {}
    for profile in ["lan", "wan"]:
        link = next(r for r in rows if r.get("profile") == profile and r["type"] == "link_configuration")
        expected = PROFILES[profile]
        if (link["nominal_mbit_s_each_direction"], link["added_rtt_ms"]) != expected:
            raise ValueError("Incorrect link configuration")
        ping = next(r["ping_stdout"] for r in rows if r.get("profile") == profile and r["type"] == "unloaded_rtt")
        goodput = {(r["trial"], r["sender_party"]): r["receiver"]["goodput_mbit_s"] for r in rows
                   if r.get("profile") == profile and r["type"] == "tcp_goodput"}
        if set(goodput) != {(i, j) for i in range(2) for j in range(2)} or min(goodput.values()) <= 0:
            raise ValueError("Incomplete goodput samples")
        stats[profile] = {"nominal_mbit_s_each_direction": expected[0], "added_rtt_ms": expected[1],
                          "ping_summary": ping.strip().splitlines()[-1],
                          "receiver_goodput_mbit_s": [goodput[k] for k in sorted(goodput)]}
    return {"sha256": hashlib.sha256(target.read_bytes()).hexdigest(), "profiles": stats}


def winpath(p):
    return subprocess.check_output(['wslpath','-w',str(p)],text=True).strip()


def shared_temp():
    win=subprocess.check_output([POWERSHELL,'-NoLogo','-NoProfile','-NonInteractive','-Command',
                                 '[System.IO.Path]::GetTempPath()'],text=True).strip()
    return Path(subprocess.check_output(['wslpath','-u',win],text=True).strip())


def read_trace(path):
    out=dict(boundaries={})
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        parts=line.split('\t')
        if parts[0]=='boundary':
            _, key, lo, hi=parts
            if key in out['boundaries']:raise ValueError('Duplicate host boundary')
            out['boundaries'][key]=[int(lo),int(hi)]
        else:
            k,v=parts
            if k in out:raise ValueError('Duplicate observer metadata')
            out[k]=int(v)
    return out


@contextlib.contextmanager
def observe(run_id,data):
    with tempfile.TemporaryDirectory(prefix="logstar-event-"+run_id+"-",dir=shared_temp()) as directory:
        relay=Path(directory)
        obs=subprocess.Popen([POWERSHELL,"-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass",
                              "-File",winpath(OBS),"-Directory",winpath(relay),"-RunId",run_id],
                             stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        old={k:os.environ.get(k) for k in ("LOGSTAR_CLOCK_DIR","LOGSTAR_CLOCK_RUN")}
        try:
            deadline=time.monotonic()+30
            while not (relay/"ready").exists() or (relay/"ready").read_text(encoding="utf-8-sig")!=run_id:
                if obs.poll() is not None or time.monotonic()>deadline:
                    raise RuntimeError("Native event observer did not become ready")
                time.sleep(.02)
            os.environ.update(LOGSTAR_CLOCK_DIR=directory,LOGSTAR_CLOCK_RUN=run_id)
            yield
        finally:
            for k,v in old.items():
                if v is None: os.environ.pop(k,None)
                else: os.environ[k]=v
            (relay/"stop").touch()
            try: output,_=obs.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                obs.kill(); output,_=obs.communicate(timeout=5)
            data["observer_output"]=output[-4000:]
            if (relay/"observations.tsv").is_file():
                data["windows_qpc"]=read_trace(relay/"observations.tsv")
            if obs.returncode:raise RuntimeError("Native event observer failed: "+data["observer_output"])


def interval(a, b, hz):
    return (max(0, (b[0]-a[1])/hz), max(0, (b[1]-a[0])/hz))


def window(a, b, native, hz):
    lo, hi = interval(native[a["key"]], native[b["key"]], hz)
    return dict(host_qpc_lower_s=lo, host_qpc_upper_s=hi, host_qpc_mid_s=(lo+hi)/2,
                guest_steady_s=(b["wall_ns"]-a["wall_ns"])/1e9,
                guest_system_s=(b["system_ns"]-a["system_ns"])/1e9,
                guest_raw_s=(b["raw_ns"]-a["raw_ns"])/1e9,
                process_user_s=(b["process_user_us"]-a["process_user_us"])/1e6,
                process_system_s=(b["process_system_us"]-a["process_system_us"])/1e6)


def add(a, b):
    return {k:a[k]+b[k] for k in a}


def max_phases(parties, name):
    # Each clock and each bound follows the paper's maximum-endpoint convention.
    times = [p["windows"][name] for p in parties]
    allowed = ("guest_steady_s", "guest_system_s", "guest_raw_s", "host_qpc_lower_s", "host_qpc_upper_s")
    out = {k:max(v[k] for v in times) for k in allowed}
    out["host_qpc_mid_s"]=(out["host_qpc_lower_s"]+out["host_qpc_upper_s"])/2
    return out
