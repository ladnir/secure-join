# Stationary preprocessing for the six paper protocols

The timed TCP parties run one Asio I/O thread and two worker threads each. Local executions and synchronous round audits run on one thread. All six protocols use fresh stationary SPIN correlations with a batch size of 1,048,576, two correlation workers and pipelined shuffle corrections. Packed Logstar requests its two permutation correlations first. The default `paper_benchmark` target remains available for the earlier single-thread grid.

## Build from a clean checkout

Use a Linux x86-64 host with AVX2 and VAES, a C++20 compiler, CMake, Git, Make, the usual Boost and libsodium build prerequisites, and Python 3.11 or later. The calibrated paper grid additionally uses WSL2 Windows interoperability, iproute2, ping and ethtool. Run the following in Bash from the Secure Join repository root. The build obtains libOTe at `1acd63e345d638aaebfabff0885dc269c8733873`, which pins SPIN at `79d45b7feeabe4d9a8a0df3e6613665ed17fc8cf`. Both peers use real correlations.

```bash
study=docs/benchmarks/rebuttal-stationary-20261206
work=$(mktemp -d)
mkdir -p "$work/deps" "$work/install"
cmake -S . -B "$work/build" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release \
  -DFETCH_AUTO=ON -DFETCH_LIBOTE=ON -DFETCH_SPIN=ON -DFETCH_SODIUM=ON \
  -DSECUREJOIN_ENABLE_BOOST=ON -DENABLE_VAES=ON \
  -DSECUREJOIN_THIRDPARTY_CLONE_DIR="$work/deps" -DSECUREJOIN_THIRDPARTY_DIR="$work/install" -DCMAKE_INSTALL_PREFIX="$work/install"
cmake --build "$work/build" --parallel 4 --target paper_benchmark_pool
exe="$work/build/frontend/paper_benchmark_pool"
digest=$(sha256sum "$exe" | cut -d' ' -f1)
mkdir "$work/results"
sudo --preserve-env=WSL_INTEROP python3 "$study/validate.py" --exe "$exe" --sha256 "$digest" --out "$work/results"
sudo --preserve-env=WSL_INTEROP python3 "$study/grid.py" --exe "$exe" --sha256 "$digest" --out "$work/results"
python3 "$study/grid.py" --aggregate --out "$work/results"
```

The runner reads the [submitted public schedules](../paper-2026/median-retune-20260911/memory-feasible/parameters.json), calibrates both links, then runs the 390 timed cells and 130 round audits sequentially. There are three timed repetitions through length 65,536 and one at each larger size. Each trial sums the parties' respective online and preprocessing byte counts. Its preprocessing time includes generator initialization and correlation generation. Its total sums the slower endpoint's time for each phase. Uninstrumented phase durations use Linux `CLOCK_MONOTONIC_RAW`. The WSL2 runner brackets whole trials with Windows QueryPerformanceCounter. The resulting CSV files contain cell summaries and network-independent costs.

On a Linux host without Windows interoperability, the same six-protocol implementation and schedules can be run with the general runner. This records Linux clocks and checks the endpoint worker counts.

```bash
sudo python3 scripts/run_paper_benchmarks.py --exe "$exe" --noise stationary \
  --batch-size 1048576 --shuffle-schedule pipelined --network-pool-threads 2 \
  --out "$work/linux-measurements.jsonl"
```

The same dependency pins support the regular-noise control. Build the ordinary target and run the same public schedules in fresh sessions with its single-thread endpoint and send-ahead shuffle corrections.

```bash
cmake --build "$work/build" --parallel 4 --target paper_benchmark
sudo python3 scripts/run_paper_benchmarks.py --exe "$work/build/frontend/paper_benchmark" \
  --noise regular --batch-size 1048576 --shuffle-schedule pipelined --out "$work/regular-measurements.jsonl"
```

## Published measurements

The [cell summaries](results/all-results.csv) contain all 390 timing cells. The [protocol costs](results/protocol-costs.csv) give the bytes and rounds for all 130 protocol and size combinations. At 1,048,576 keys per list the fresh grid used one trial per protocol on each link.

| Link | Protocol | Preprocessing (s) | Online (s) | Total (s) |
| --- | --- | ---: | ---: | ---: |
| LAN | Logstar | 60.445 | 5.159 | 65.604 |
| LAN | Batcher | 67.823 | 7.961 | 75.783 |
| WAN | Logstar | 135.178 | 39.346 | 174.524 |
| WAN | Batcher | 68.541 | 75.278 | 143.819 |

The [raw endpoint measurements](results/measurements.jsonl) and [trial clock checks](results/clock-checks.jsonl) use matching trial identifiers. The [manifest](results/manifest.json) records the executable, parameter and result checksums, measured link properties, and endpoint paging observations. To regenerate both CSVs from the posted measurements, run the following from the repository root.

```bash
python3 docs/benchmarks/rebuttal-stationary-20261206/grid.py --aggregate \
  --out docs/benchmarks/rebuttal-stationary-20261206/results
```

## Original million-key WAN control

The following reads the four archived endpoint observations and their independently bracketed phase boundaries. It checks each run identity, settings, phase markers, host power and the agreement of Linux raw time with the native Windows intervals.

```bash
python3 "$study/check_native.py"
```

| Public seed | Protocol | Preprocessing (s) | Online (s) | Total (s) |
| --- | --- | ---: | ---: | ---: |
| 1000 | Logstar | 142.538 | 40.676 | 183.214 |
| 1001 | Logstar | 142.052 | 40.858 | 182.909 |
| 1000 | Batcher | 67.446 | 78.448 | 145.895 |
| 1001 | Batcher | 68.277 | 79.255 | 147.532 |

The two-seed arithmetic means for preprocessing were 142.295 s and 67.862 s. To run new phase-bracketed observations from a clean checkout, build the QPC target and choose a fresh output directory.

```bash
cmake --build "$work/build" --parallel 4 --target paper_benchmark_pool_qpc
for seed in 1000 1001; do
  sudo --preserve-env=WSL_INTEROP python3 "$study/run_native.py" \
    --exe "$work/build/frontend/paper_benchmark_pool_qpc" --out "$work/native" --seed "$seed"
done
```

The [original control build record](native-control/build.json) identifies the measured ELF, its two instrumented source files and the linked archives. The [source patch](native-control/anchor.patch) against the release's two C++ files reconstructs the original instrumented source. The [production build record](production-build.json) identifies the uninstrumented executable used for the grid. The native control records contain aggregate costs, public seeds, phase events and observer brackets.
