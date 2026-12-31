# Secure Join

Secure Join is a C++20 library for two-party computation on secret-shared
tables. It supports [one-to-one joins](secure-join/Join/OoJoin.h),
[one-to-many joins](secure-join/Join/OmJoin.h), and **stable merge** of two
sorted lists. The merge protocols can be used independently of the joins.

[Build](#build-on-linux) · [Run a merge](#run-a-merge) · [Run a join](#run-a-join) ·
[Tests](#check-correctness) · [Paper benchmarks](#paper-benchmarks) · [C++ API](#use-the-library)

The four merge implementations accompany
[**Logstar: Efficient Linear\* Time Secure Merge**](https://eprint.iacr.org/2024/159)
by Suvradip Chakraborty, Stanislav Peceny, Srinivasan Raghuraman, and Peter Rindal
(IACR ePrint 2024/159). The benchmarks also include Batcher merge and shuffled
quicksort as baselines.

| Protocol | When to use it | `secJoinfrontend` arguments |
| --- | --- | --- |
| [Logstar](docs/pi-logstar.md) | Equal lengths, optimized for online communication | `-bench -logstar` |
| [Median](docs/pi-median.md) | Equal lengths, optimized for online rounds | `-bench -pimedian` |
| [SquareRootMerge](docs/root-merge.md) | List lengths near $\sqrt{n}$ and $n$ | `-bench -rootmerge --method sqrt` |
| [CubeRootMerge](docs/root-merge.md) | List lengths near $\sqrt[3]{n}$ and $n$ | `-bench -rootmerge --method cube` |

## Build on Linux

Use Bash on x86-64 Linux with AVX2, VAES and VPCLMULQDQ. These commands
were tested on Ubuntu 24.04 under WSL2 with GCC 13 and CMake 3.28.
You need Git, a C++20 compiler, CMake, Make, Autoconf, Automake, Libtool,
pkg-config, curl and Python 3.11 or newer. CMake downloads and builds
dependencies, including Boost and the pinned cryptographic libraries.
TCP examples and the paper benchmarks require `SECUREJOIN_ENABLE_BOOST=ON`,
as set below. Build on the machine that will run the binaries because
the release build uses native CPU instructions.

For a fresh checkout, clone the default branch.

```bash
git clone https://github.com/ladnir/secure-join.git
cd secure-join
```

If you already have this code, start here. Run all remaining commands from
the repository root. Use a clean `out/` directory to avoid reusing older
dependency builds.

```bash
cmake -S . -B out/build/linux -DCMAKE_BUILD_TYPE=Release \
  -DFETCH_AUTO=ON -DFETCH_LIBOTE=ON -DFETCH_SPIN=ON -DFETCH_SODIUM=ON \
  -DSECUREJOIN_ENABLE_BOOST=ON -DENABLE_VAES=ON \
  -DCMAKE_INSTALL_PREFIX="$PWD/out/install/linux"
cmake --build out/build/linux --parallel 4 --target \
  secJoinfrontend
```

The static library is `out/build/linux/secure-join/libsecureJoin.a`.
The single executable is `out/build/linux/frontend/secJoinfrontend`.
All protocols are compiled into `secureJoin`; tests are in `secureJoin_Tests`.
TCP benchmarks require Boost. Local runs and tests also build without Boost.
The examples use the build tree and require no installation.

## Run a merge

Run both parties locally on two sorted lists of 64 unsigned 32-bit keys each.
The duplicate keys exercise stable tie breaking.

```bash
out/build/linux/frontend/secJoinfrontend -bench -logstar --n 64 --bits 32 --base 4 --block 4 \
  --pattern duplicates --batch-size 32768
```

A successful run prints JSON with `"real_crypto":true` and `"verified":true`.
The merge benchmark modes use public synthetic keys, including in TCP mode.
They reconstruct the permutation after timing to check it against a stable
plaintext merge. For private data, use the [library API](#use-the-library)
and keep the output shares private.

### Try the other protocols

For Median, `--n` is the length of **each** list. For the root protocols and
Batcher, `--m` and `--n` specify the short and long lengths. For
[shuffled quicksort](docs/shuffled-quicksort.md), `--n` is the **total**
length and `--left` specifies how many rows belong to the first list.

```bash
out/build/linux/frontend/secJoinfrontend -bench -pimedian --n 64 --bits 32 --batch-size 32768
out/build/linux/frontend/secJoinfrontend -bench -rootmerge --method sqrt --m 8 --n 64 --bits 32 --batch-size 32768
out/build/linux/frontend/secJoinfrontend -bench -rootmerge --method cube --m 4 --n 64 --bits 32 --batch-size 32768
out/build/linux/frontend/secJoinfrontend -bench -rootmerge --method batcher --m 64 --n 64 --bits 32 --batch-size 32768
out/build/linux/frontend/secJoinfrontend -bench -shuffledquicksort --n 128 --left 64 --bits 32 --batch-size 32768
```

The planner reports circuit costs for 1,048,576 keys per list without
generating correlations or executing a merge.

```bash
out/build/linux/frontend/secJoinfrontend -bench -logstar --n 1048576 --bits 32 --base 4 --block 4 --plan
```

### Run the two parties over TCP

This example starts party 0 in the background and connects party 1 on
localhost. Both use the same public parameters. Each prints its own result.

```bash
out/build/linux/frontend/secJoinfrontend -bench -logstar --n 64 --base 4 --block 4 --batch-size 32768 \
  --party 0 --address 127.0.0.1:12123 &
server=$!
out/build/linux/frontend/secJoinfrontend -bench -logstar --n 64 --base 4 --block 4 --batch-size 32768 \
  --party 1 --address 127.0.0.1:12123
wait "$server"
```

## Run a join

These examples join two synthetic tables of 4,096 rows each with two workers
per party. The first uses stationary SPIN and the second uses regular noise.
Keep `-mock 0` to generate real correlations in the join benchmark.

```bash
out/build/linux/frontend/secJoinfrontend -bench -join -nn 12 -nt 2 -mock 0
out/build/linux/frontend/secJoinfrontend -bench -join -nn 12 -nt 2 -mock 0 -regular
```

The program checks the result against a plaintext one-to-many join, then
prints the input sizes, elapsed time, and online and preprocessing bytes per
input row. The join benchmark uses deterministic test data and seeds.

## Check correctness

All C++ tests use the existing `oc::TestCollection` harness in
`secureJoin_Tests`. Run the full suite with `secJoinfrontend -u`, list tests
with `-list`, or select tests by name:

```bash
out/build/linux/frontend/secJoinfrontend -u PiLogStar_Test RootMerge_Test PiMedian_Test QuickSort_Test
out/build/linux/frontend/secJoinfrontend -u MergeComparison_Test BatcherMerge_Test PiLogStar_Parameters_Test
out/build/linux/frontend/secJoinfrontend -u OmJoin_join_Test
```

## Paper benchmarks

The common six-protocol runner is `secJoinfrontend -bench -merge`.
Use `--pool-threads 0` or `--pool-threads 2` to select the TCP worker count.
Both modes use the same library; no protocol source is rebuilt for a benchmark.

The [six-protocol evaluation](docs/benchmarks/logstar/README.md)
includes the [dependency revisions](docs/benchmarks/logstar/production-build.json),
[390 timing summaries](docs/benchmarks/logstar/results/all-results.csv)
and [communication and round counts for 130 cases](docs/benchmarks/logstar/results/protocol-costs.csv).
The LAN and WAN links were emulated on one machine.

Reproduce the Logstar round audit for 1,024 keys per list using the
[recorded parameters](docs/benchmarks/parameters.json).
This local audit counts synchronous message waves. The network benchmarks
use separate TCP endpoints with two workers each.

```bash
out/build/linux/frontend/secJoinfrontend -bench -merge --method logstar --m 1024 --n 1024 \
  --bits 32 --noise stationary --batch-size 1048576 --concurrency 2 \
  --shuffle-schedule pipelined --block 16 --pool-threads 0 --seed 1000 --audit-rounds
```

The archived run reports `"offline_rounds":18` and `"online_rounds_measured":78`.
The online bound is 79 rounds. Timings will vary by machine.

The following check compares four archived million-key WAN runs with
independent clock readings. It reads the saved observations without
launching new experiments.

```bash
python3 docs/benchmarks/logstar/check_native.py
```

To regenerate both CSVs from the archived measurements, use a separate
output directory. The script validates 930 timed trials and 130 round
audits. Both `cmp` commands should finish silently.

```bash
study=docs/benchmarks/logstar
mkdir -p out/verified-results
cp "$study/results/measurements.jsonl" out/verified-results/
python3 "$study/grid.py" --aggregate --out out/verified-results
cmp "$study/results/all-results.csv" out/verified-results/all-results.csv
cmp "$study/results/protocol-costs.csv" out/verified-results/protocol-costs.csv
```

## Use the library

The [Logstar API](secure-join/Sort/PiLogStar.h) takes two sorted lists of
XOR-shared unsigned keys. It returns XOR shares of a **gather permutation**
`pi`. Output row `i` comes from row `pi[i]` of the concatenated inputs.
For example, merging `[2, 5]` and `[2, 3]` gives the zero-based permutation
`[0, 2, 3, 1]`. Equal keys keep their original order, with the left list first.

Initialize a fresh `PiLogStar` with a real `CorGenerator`, call `preprocess()`,
and run `prepare()` concurrently with `CorGenerator::start()`. Once both
finish, call `merge()` once. Keep the returned shares private in an application.
See the [example driver](frontend/logstar.cpp) and [security assumptions](docs/pi-logstar-security-status.md).
The implementation targets semi-honest parties and uses the concrete
construction without the paper's optional pruning extension.

### Optional local installation

The installation rules include dependency test libraries. Build the full
set of default targets before installing into the `out/install/linux`
prefix configured above.

```bash
cmake --build out/build/linux --parallel 4
cmake --install out/build/linux
```

For a separate CMake project, add the absolute path of `out/install/linux`
to `CMAKE_PREFIX_PATH`. The installed package requires an explicit target
import and header search path. After defining your executable `my_app`,
add these lines to its `CMakeLists.txt`.

```cmake
find_package(secureJoin CONFIG REQUIRED)
find_package(libOTe CONFIG REQUIRED)
include("${secureJoin_DIR}/secureJoinTargets.cmake")
find_path(SECUREJOIN_HEADERS secure-join/Sort/PiLogStar.h PATH_SUFFIXES secureJoin REQUIRED)
target_include_directories(my_app PRIVATE "${SECUREJOIN_HEADERS}")
target_link_libraries(my_app PRIVATE visa::secureJoin)
```

### Correlation modes

`CorGenerator::init` defaults to stationary noise with 32,768 correlations
per batch. Each worker keeps a SPIN bank per padded size. Reusing the generator
retains public banks and starts a fresh private session. Banked SPIN uses the
heuristic setup. Passing `oc::SdNoiseDistribution::Regular` as the fifth
argument selects fresh PPRF noise with 1,048,576 correlations per batch.

To override the batch size, pass `batchSize, mock, noise` after the worker
count. Both parties must agree on the mode and batch size. Stationary mode
also requires matching worker counts. In the join benchmark, `-b` takes a
base-two exponent. The merge programs take the batch size directly.

### Join performance

For a full join with 16,384 rows per party, the median time fell from
2.360 s in v1.0 (Tungsten, commit `7211d17`) to 0.794 s in v1.1 (stationary
SPIN). Communication fell from 43,870 to 8,018 bytes per input row. These
figures come from 12 runs on an AMD Ryzen 9 7950X with four workers per party,
32,768 correlations per batch, local sockets, and real base OTs.

### Permutations and alternating-moduli PRF

The library implements the [permutation protocols](https://eprint.iacr.org/2024/547)
and the [alternating-moduli secret-shared PRF](https://eprint.iacr.org/2024/582).
For a 512-bit input $X$, the two-key construction computes
$B\rho(A(X \mathbin{\&} k) + k')$. The binary mask $k$ has 512 bits.
The independent offset $k'$ has 256 uniform trits and stays fixed across
evaluations with that key. Addition is over $\mathbb F_3$, $\rho$ maps
$(0,1,2)$ to $(0,1,0)$ coordinatewise, and $B$ acts over $\mathbb F_2$.

Use `AltModPrf::KeyType::sample(prng)` to generate both components. An existing
mask with an all-zero offset reproduces the v1.1 function. The 128-bit join
interface expands its input first. The clear `evalExpanded` and two-party
`evaluateExpanded` interfaces take 512-bit inputs in bit-sliced form. In
shared-key mode the parties XOR-share $k$ and additively share $k'$ modulo
three. Each party adds its offset share locally before the modulus switch,
with no additional OTs or messages.
