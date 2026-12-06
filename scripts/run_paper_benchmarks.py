#!/usr/bin/env python3
"""Reproducible, serial six-protocol sweep; resume only an identical executable.

The pooled benchmark can use two extra workers per network party. Public parameters are frozen
before execution. A round audit is a separate fresh-crypto execution whose
timing is never pooled with the real TCP measurements.
"""
import argparse, datetime, hashlib, json, os, pathlib, platform, subprocess, sys, time, uuid
from benchmark_logstar import trial, PROFILES
from benchmark_root_merge import ceil_root

ROOT=pathlib.Path(__file__).resolve().parents[1]
OUT=ROOT/'docs/benchmarks/paper-2026'
EXE=ROOT/'out/build/linux/frontend/paper_benchmark'
PUBLISHED_PARAMS=OUT/'median-retune-20260911/memory-feasible/parameters.json'
DEFAULT_BATCH={'stationary':1<<15,'regular':1<<20}

def correlation_options(noise_mode,batch_size,shuffle_schedule='streaming'):
    options = ['--bits','32','--noise',noise_mode,'--batch-size',str(batch_size),'--concurrency','2']
    # The original SPIN binary supports only streaming and has no schedule flag.
    if shuffle_schedule != 'streaming':
        options.extend(['--shuffle-schedule', shuffle_schedule])
    return options

def configurations(params,noise_mode,batch_size,shuffle_schedule='streaming'):
    common=correlation_options(noise_mode,batch_size,shuffle_schedule)
    for item in params['sizes']:
        n=item['n']
        for shape,methods in [('balanced',['logstar','median','batcher','quick']),('cube',['cube','batcher','quick']),('sqrt',['sqrt','batcher','quick'])]:
            m=n if shape=='balanced' else ceil_root(n,3 if shape=='cube' else 2)
            for method in methods:
                opts=['--method',method,'--m',str(m),'--n',str(n),*common]
                if method in item['selected']:opts+=item['selected'][method]['options']
                if method=='quick':opts+=['--terminal','8','--pivots','1']
                yield dict(shape=shape,method=method,m=m,n=n,options=opts,noise_mode=noise_mode,batch_size=batch_size,
                           shuffle_schedule=shuffle_schedule)

def write_row(path,row):
    with path.open('a') as f:f.write(json.dumps(row)+'\n');f.flush()

def timed_trial(exe, options, profile, timeout):
    wall_start = time.time_ns()
    monotonic_start = time.monotonic_ns()
    rows = trial(exe, options, profile, timeout)
    monotonic_elapsed = (time.monotonic_ns() - monotonic_start) / 1e9
    wall_elapsed = (time.time_ns() - wall_start) / 1e9
    for row in rows:
        row.update(driver_wall_elapsed_s=wall_elapsed, driver_monotonic_elapsed_s=monotonic_elapsed)
    return rows, monotonic_elapsed

def record_trial(exe,config,profile,repeat,sha,timeout,audit=False):
    opts=[*config['options'],'--seed',str(1000+repeat)]
    workers = 0 if profile == 'local' else config.get('network_pool_threads', 0)
    if 'network_pool_threads' in config:
        opts += ['--pool-threads', str(workers)]
    if audit:opts+=['--audit-rounds']
    rows, elapsed = timed_trial(exe, opts, profile, timeout)
    for row in rows:
        if (row.get('correlation_backend')!='spin' or row.get('noise_mode')!=config['noise_mode']
                or row.get('batch_size')!=config['batch_size'] or row.get('cold_session') is not True):
            raise RuntimeError('Executable used different correlation settings than requested')
        schedule = row.setdefault('shuffle_schedule', 'streaming')
        if schedule != config.get('shuffle_schedule', 'streaming'):
            raise RuntimeError('Executable used a different shuffle schedule than requested')
        if not row.get('verified') or not row.get('real_crypto'):raise RuntimeError('Unverified or mock run')
        if row.get('peak_sampled_swap_kib',0):
            if not audit:raise RuntimeError('Paging observed; reject timing')
            # Paging changes elapsed time, not transcript bytes or synchronous
            # wave counts. Audit timings never enter the published results.
            row['audit_paging_allowed']=True
        if row.get('refills',0):raise RuntimeError('QuickSort reserve exhausted; record separately before changing configuration')
        if row.get('os_threads') != 1 + workers or row.get('worker_pool_threads', 0) != workers:
            raise RuntimeError('Incorrect thread setting')
        if 'network_pool_threads' in config and row.get('phase_clock') != 'CLOCK_MONOTONIC_RAW':
            raise RuntimeError('Pooled timing requires CLOCK_MONOTONIC_RAW')
    tid=uuid.uuid4().hex
    for row in rows:
        row.update(shape=config['shape'],profile=profile,repeat=repeat,trial_id=tid,
                   executable_sha256=sha,command=[str(exe),*opts],utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    return rows, elapsed

def validate(out,exe,noise_mode,batch_size,timeout,shuffle_schedule='streaming',network_pool_threads=None):
    sha=hashlib.sha256(exe.read_bytes()).hexdigest()
    for method in ['logstar','median','cube','sqrt','batcher','quick']:
        m,n=(256,256) if method in ['logstar','median','quick'] else (7,65)
        opts=['--method',method,'--m',str(m),'--n',str(n),*correlation_options(noise_mode,batch_size,shuffle_schedule)]
        if method=='median':opts+=['--base-case','8','--max-depth','1','--children','8','--cube-blocks','4','--leaf','allpairs']
        config=dict(shape='validation',method=method,m=m,n=n,options=opts,noise_mode=noise_mode,batch_size=batch_size,
                    shuffle_schedule=shuffle_schedule)
        if network_pool_threads is not None:
            config['network_pool_threads'] = network_pool_threads
        normal,_=record_trial(exe,config,'local',0,sha,timeout)
        audit,_=record_trial(exe,config,'local',0,sha,timeout,True)
        for key in ['offline_sent_bytes','online_sent_bytes','padded_ands']:
            if method!='quick' and normal[0][key]!=audit[0][key]:raise RuntimeError(f'Audit changed {method} {key}')
        if audit[0]['offline_rounds']<1 or audit[0]['online_rounds_measured']<1:raise RuntimeError('Missing round count')
        tcp,_=record_trial(exe,config,'tcp',0,sha,timeout)
        if len(tcp)!=2 or {r['party'] for r in tcp}!={0,1}:raise RuntimeError('Unpaired endpoints')
        for phase in ['offline','online']:
            delta=sum(r[phase+'_sent_bytes'] for r in tcp)-normal[0][phase+'_sent_bytes']
            print('transport-byte-delta',method,phase,delta,flush=True)
            # Configuration traffic uses a separate, excluded control stream.
            # Check that transport framing does not change the application cost.
            if method!='quick' and abs(delta)>64:
                raise RuntimeError(f'Unexpected TCP payload change: {method} {phase} {delta}')
        for r in normal+audit+tcp:write_row(out,r)
        for pattern in ['equal','duplicates','max']:
            cfg=dict(config,options=[*opts,'--pattern',pattern])
            rows,_=record_trial(exe,cfg,'local',1,sha,timeout)
            for r in rows:write_row(out,r)
        print('validated',method,'rounds',audit[0]['offline_rounds'],audit[0]['online_rounds_measured'],flush=True)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--validate',action='store_true');ap.add_argument('--parameters',type=pathlib.Path,default=PUBLISHED_PARAMS)
    ap.add_argument('--exe',type=pathlib.Path,default=EXE)
    ap.add_argument('--network-pool-threads', type=int, choices=(0, 2),
                    help='Select pooled executable with raw-clock timing and this many network workers')
    ap.add_argument('--noise',choices=DEFAULT_BATCH,default='stationary')
    ap.add_argument('--shuffle-schedule', choices=('streaming', 'pipelined'), default='streaming',
                    help='Select the communication schedule for the shuffle wPRF corrections')
    ap.add_argument('--batch-size',type=int,help='Correlation entries per batch (defaults: stationary 32768, regular 1048576)')
    ap.add_argument('--out',type=pathlib.Path);ap.add_argument('--profiles',default='local,lan,wan')
    ap.add_argument('--min-exp',type=int,default=8);ap.add_argument('--max-exp',type=int,default=20)
    ap.add_argument('--methods',help='Optional comma-separated methods for an initial stress subset')
    ap.add_argument('--shapes',help='Optional comma-separated shapes for an initial stress subset')
    ap.add_argument('--trials',type=int,default=3);ap.add_argument('--large-trials',type=int,default=1)
    ap.add_argument('--timeout',type=int,default=7200);ap.add_argument('--audit-only',action='store_true')
    ap.add_argument('--skip-audits',action='store_true');a=ap.parse_args()
    a.exe=a.exe.resolve(strict=True)
    if a.batch_size is None:
        a.batch_size=DEFAULT_BATCH[a.noise]
    if not (1024<=a.batch_size<=1<<26 and a.batch_size%256==0):
        ap.error('--batch-size must be a multiple of 256 between 1024 and 67108864')
    if a.out is None:
        name='validation' if a.validate else 'measurements'
        folder=f'{a.noise}-{a.batch_size}'
        if a.shuffle_schedule!='streaming':
            folder+='-'+a.shuffle_schedule
        if a.network_pool_threads is not None:
            folder += '-pool' + str(a.network_pool_threads)
        a.out=ROOT/'out'/'paper-benchmarks'/folder/(name+'.jsonl')
    a.out.parent.mkdir(parents=True,exist_ok=True)
    sha=hashlib.sha256(a.exe.read_bytes()).hexdigest()
    previous=[json.loads(l) for l in a.out.read_text().splitlines()] if a.out.exists() else []
    for r in previous:
        if r.get('executable_sha256')!=sha:raise RuntimeError('Changed executable on resume')
        if r['type'] == 'environment' and r.get('network_pool_threads') != a.network_pool_threads:
            raise RuntimeError('Changed network worker count on resume')
        if r.get('noise_mode')!=a.noise or r.get('batch_size')!=a.batch_size:
            raise RuntimeError('Changed correlation settings on resume')
        if r.get('shuffle_schedule','streaming')!=a.shuffle_schedule:
            raise RuntimeError('Changed shuffle schedule on resume')
    if a.validate:
        validate(a.out,a.exe,a.noise,a.batch_size,a.timeout,a.shuffle_schedule,a.network_pool_threads)
        return
    params=json.loads(a.parameters.read_text());configs=list(configurations(params,a.noise,a.batch_size,a.shuffle_schedule))
    if a.network_pool_threads is not None:
        for config in configs:
            config['network_pool_threads'] = a.network_pool_threads
    configs=[c for c in configs if (1<<a.min_exp)<=c['n']<=(1<<a.max_exp)]
    if len(configs)!=(a.max_exp-a.min_exp+1)*10:raise RuntimeError('Incomplete parameter file')
    for field,requested in [('method',a.methods),('shape',a.shapes)]:
        if requested:
            wanted=set(requested.split(','))
            if not wanted<={c[field] for c in configs}:raise ValueError('Unknown '+field+' selection')
            configs=[c for c in configs if c[field] in wanted]
    if not configs:raise ValueError('Empty experiment selection')
    paramsha=hashlib.sha256(a.parameters.read_bytes()).hexdigest()
    for r in previous:
        if r.get('type')=='environment' and r['parameters_sha256']!=paramsha:raise RuntimeError('Changed parameters on resume')
    grouped={}
    for r in previous:
        if r.get('verified'):grouped.setdefault((r['type'],r['shape'],r['method'],r['n'],r['profile'],r['repeat']),[]).append(r)
    done={k for k,v in grouped.items() if (v[0]['party']==-1 and len(v)==1) or (len(v)==2 and {r['party'] for r in v}=={0,1})}
    meta=dict(type='environment',executable_sha256=sha,parameters_sha256=paramsha,platform=platform.platform(),
              correlation_backend='spin',noise_mode=a.noise,batch_size=a.batch_size,cold_session=True,
              shuffle_schedule=a.shuffle_schedule,
              controller_pid=os.getpid(),parent_pid=os.getppid(),
              cpu_model=next(l.split(':',1)[1].strip() for l in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),
              meminfo=pathlib.Path('/proc/meminfo').read_text(),profiles={p:PROFILES.get(p) for p in a.profiles.split(',')},
              trials=a.trials,large_trials=a.large_trials,large_from_exp=17,argv=sys.argv,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    if a.network_pool_threads is not None:
        meta.update(network_pool_threads=a.network_pool_threads, phase_clock='CLOCK_MONOTONIC_RAW')
    write_row(a.out,meta)
    for profile in (['local-audit'] if a.audit_only else ([] if a.skip_audits else ['local-audit'])+a.profiles.split(',')):
        for exp in range(a.min_exp,a.max_exp+1):
            count=1 if profile=='local-audit' else a.trials if exp<=16 else a.large_trials
            selected=[c for c in configs if c['n']==1<<exp]
            for repeat in range(count):
                order=selected[repeat%len(selected):]+selected[:repeat%len(selected)]
                if repeat%2:order=list(reversed(order))
                for c in order:
                    audit=profile=='local-audit';transport='local' if audit else profile
                    key=('round_audit' if audit else 'benchmark',c['shape'],c['method'],c['n'],transport,repeat)
                    if key in done:continue
                    print('START',profile,exp,c['shape'],c['method'],repeat,flush=True)
                    try:rows,elapsed=record_trial(a.exe,c,transport,repeat,sha,a.timeout,audit)
                    except Exception as error:
                        write_row(a.out,dict(type='failure',executable_sha256=sha,shape=c['shape'],method=c['method'],n=c['n'],profile=transport,repeat=repeat,audit=audit,parameters_sha256=paramsha,
                            noise_mode=a.noise,batch_size=a.batch_size,shuffle_schedule=a.shuffle_schedule,
                            utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),error=str(error)))
                        raise
                    for r in rows:write_row(a.out,r)
                    print('DONE',profile,exp,c['shape'],c['method'],repeat,'elapsed_s',round(elapsed,2),
                          'offline_ms',max(r['offline_ms'] for r in rows),'online_ms',max(r['online_ms'] for r in rows),
                          'rss_MiB',round(max(r['peak_sampled_rss_kib'] for r in rows)/1024,1),flush=True)

if __name__=='__main__':main()
