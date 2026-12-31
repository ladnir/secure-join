# Stationary preprocessing for the six paper protocols

The timed TCP parties run one Asio I/O thread and two worker threads each. Local executions and synchronous round audits run on one thread. All six protocols use fresh stationary SPIN correlations with a batch size of 1,048,576, two correlation workers and pipelined shuffle corrections. Packed Logstar requests its two permutation correlations first for every library caller. The common runner is `secJoinfrontend -bench -merge`; `--pool-threads 0` selects a single-thread endpoint, and `--pool-threads 2` selects two workers. Scripts add these frontend arguments automatically, so `--exe` takes only the executable path.

## Build from a clean checkout

Use a Linux x86-64 host with AVX2 and VAES, a C++20 compiler, CMake, Git, Make, the usual Boost and libsodium build prerequisites, and Python 3.11 or later. The calibrated paper grid additionally uses WSL2 Windows interoperability, iproute2, ping and ethtool. Run the following in Bash from the Secure Join repository root. The build obtains libOTe at `1acd63e345d638aaebfabff0885dc269c8733873`, which pins SPIN at `79d45b7feeabe4d9a8a0df3e6613665ed17fc8cf`. Both peers use real correlations.

```bash
study=docs/benchmarks/logstar
work=$(mktemp -d)
mkdir -p "$work/deps" "$work/install"
cmake -S . -B "$work/build" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release \
  -DFETCH_AUTO=ON -DFETCH_LIBOTE=ON -DFETCH_SPIN=ON -DFETCH_SODIUM=ON \
  -DSECUREJOIN_ENABLE_BOOST=ON -DENABLE_VAES=ON \
  -DSECUREJOIN_THIRDPARTY_CLONE_DIR="$work/deps" -DSECUREJOIN_THIRDPARTY_DIR="$work/install" -DCMAKE_INSTALL_PREFIX="$work/install"
cmake --build "$work/build" --parallel 4 --target secJoinfrontend
exe="$work/build/frontend/secJoinfrontend"
digest=$(sha256sum "$exe" | cut -d' ' -f1)
mkdir "$work/results"
sudo --preserve-env=WSL_INTEROP python3 "$study/validate.py" --exe "$exe" --sha256 "$digest" --out "$work/results"
sudo --preserve-env=WSL_INTEROP python3 "$study/grid.py" --exe "$exe" --sha256 "$digest" --out "$work/results"
python3 "$study/grid.py" --aggregate --out "$work/results"
```

The runner reads the [public schedules](../parameters.json), calibrates both links, then runs the 390 timed cells and 130 round audits sequentially. There are three timed repetitions through length 65,536 and one at each larger size. Each trial sums the parties' respective online and preprocessing byte counts. Its preprocessing time includes generator initialization and correlation generation. Its total sums the slower endpoint's time for each phase. Uninstrumented phase durations use Linux `CLOCK_MONOTONIC_RAW`. The WSL2 runner brackets whole trials with Windows QueryPerformanceCounter. The resulting CSV files contain cell summaries and network-independent costs.

On a Linux host without Windows interoperability, the same six-protocol implementation and schedules can be run with the general runner. This records Linux clocks and checks the endpoint worker counts.

```bash
sudo python3 scripts/run_paper_benchmarks.py --exe "$exe" --noise stationary \
  --batch-size 1048576 --shuffle-schedule pipelined --network-pool-threads 2 \
  --out "$work/linux-measurements.jsonl"
```

The same executable supports the regular-noise control. Run the same public schedules in fresh sessions with a single-thread endpoint and send-ahead shuffle corrections.

```bash
cmake --build "$work/build" --parallel 4 --target secJoinfrontend
sudo python3 scripts/run_paper_benchmarks.py --exe "$work/build/frontend/secJoinfrontend" \
  --noise regular --batch-size 1048576 --shuffle-schedule pipelined --network-pool-threads 0 \
  --out "$work/regular-measurements.jsonl"
```

## Public schedules and provenance

[parameters.json](../parameters.json) contains the selected command-line options and circuit checks for 13 list sizes. The runner uses the same 52 schedules for Logstar, Median, CubeRootMerge and SquareRootMerge as the original study. Batcher and Shuffled QuickSort use the fixed settings in [the runner](../../../scripts/run_paper_benchmarks.py). The public file omits machine paths, planner commands and unselected candidates.

The archive retains the original planner file's SHA-256. Its old relative path in the measurements is metadata. A fresh checkout only needs the public file. The [summarizer](../../../scripts/summarize_paper_benchmarks.py) accepts this mapping only for the archived measurements, and checks new runs against their own parameter files. It accepts uniform LF or CRLF line endings.

| File | SHA-256 |
| --- | --- |
| Planner report at measurement time (CRLF) | `50f0c6a35e3142946fb402af64b8cd8b259f8126a358c92ebd450414433487e2` |
| Public parameters (LF) | `d4afe3dc4d842e34639740fed9319ab962ab16db03e5375cbff882a31669deac` |
| Archived measurements (LF) | `132d80f5e87c3a9cbdaedf08f4ccedab7d32c4094b4d5fa35a12a192a56b4ecc` |

To reproduce the public file from the original report, retain `key_bits` and `sizes` in that order. For each size, retain `n` and `selected`. Keep the methods in their original order. For each method retain `options`, `rounds`, `payload` and its padded AND count (`padded_ands` for Logstar, `online_gmw_ands_padded` otherwise), in that order. Serialize with Python's `json.dumps(data, indent=2)` and a final LF.

## Published measurements

The [cell summaries](results/all-results.csv) contain all 390 timing cells. The [protocol costs](results/protocol-costs.csv) give the bytes and rounds for all 130 protocol and size combinations. At 1,048,576 keys per list the fresh grid used one trial per protocol on each link.

| Link | Protocol | Preprocessing (s) | Online (s) | Total (s) |
| --- | --- | ---: | ---: | ---: |
| LAN | Logstar | 60.445 | 5.159 | 65.604 |
| LAN | Batcher | 67.823 | 7.961 | 75.783 |
| WAN | Logstar | 135.178 | 39.346 | 174.524 |
| WAN | Batcher | 68.541 | 75.278 | 143.819 |

The [raw endpoint measurements](results/measurements.jsonl) and [trial clock checks](results/clock-checks.jsonl) use matching trial identifiers. The [manifest](results/manifest.json) records the executable, parameter and result checksums, measured link properties, and endpoint paging observations. To verify the published grid, regenerate both CSVs in a temporary directory and compare them with the archived files. Run the following from the repository root with Python 3.11 or later. This step needs neither a build nor network access.

```bash
study=docs/benchmarks/logstar
check=$(mktemp -d)
cp "$study/results/measurements.jsonl" "$check/"
python3 "$study/grid.py" --aggregate --out "$check"
cmp "$check/all-results.csv" "$study/results/all-results.csv"
cmp "$check/protocol-costs.csv" "$study/results/protocol-costs.csv"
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

The two-seed arithmetic means for preprocessing were 142.295 s and 67.862 s. To run new phase-bracketed observations from a clean checkout, build the main executable and choose a fresh output directory. The script enables its Linux `--observe-phases` mode at runtime.

```bash
cmake --build "$work/build" --parallel 4 --target secJoinfrontend
for seed in 1000 1001; do
  sudo --preserve-env=WSL_INTEROP python3 "$study/run_native.py" \
    --exe "$work/build/frontend/secJoinfrontend" --out "$work/native" --seed "$seed"
done
```

The [original control build record](native-control/build.json) identifies the measured ELF, its two instrumented source files and the linked archives. The [source patch](native-control/anchor.patch) against the release's two C++ files reconstructs the original instrumented source. The [production build record](production-build.json) identifies the uninstrumented executable used for the grid. The native control records contain aggregate costs, public seeds, phase events and observer brackets.

The production record, source patch, hashes, and raw command lines preserve the original standalone benchmark at PR commit `1276da5f85e6c7bd1911d58ed1d4c6203779a73a`. They are historical provenance, not build instructions for the current tree. The runner now lives in `frontend/merge_benchmark.cpp` and calls the same library as every other frontend mode. Rebuild `secJoinfrontend` and collect fresh measurements for the current implementation; do not reuse an archived executable checksum.
