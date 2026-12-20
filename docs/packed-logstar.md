# Concrete Pi-logstar optimization

[PackedLogStar](../secure-join/Sort/PackedLogStar.cpp) specializes one
partition of [Pi-logstar](pi-logstar.md) for two equal power-of-two input
lengths and a terminal block size of at most 16. It returns the same stable
XOR-shared gather permutation as the general recursive implementation.
Padded inputs and deeper schedules use the general path. Use `--packed 0`
to request that path explicitly.

The default configuration reuses neighboring comparisons for the interval
masks and computes global ranks locally. Use `--optimized 0` to measure
the variant with explicit interval comparisons and block-rank additions.

## Block representation and comparisons

Let each list contain `n` keys and let the public power-of-two block size be `m`.
Every initial block contains consecutive original indices. Store one block ID,
one validity bit, and `m` keys, rather than repeating an index and validity bit
beside every key. The source list is the high bit of the block ID. Permuting and
broadcasting blocks preserves this representation.

Representatives are ordered by `(key, block ID)`. They contain no padding, so
no infinity bit is needed. The representative network carries its own block ID
as the permutation payload; a second 32-bit copy is unnecessary.

Let `B_i` be the block at position `i` in representative order and `S_i`
its last predecessor from the opposite list. A shared bit `v_i` records
whether that predecessor exists. Order keys by `(key, original source)`,
with the left source first on ties.

Each terminal merge uses the comparison matrix
`L_i[j,k] = v_i AND (S_i[k] < B_i[j])`. Whenever a predecessor exists,
its minimum precedes every row of `B_i`, so `L_i[j,0] = v_i`. This lets
the optimized implementation omit the predecessor's first key from the
broadcast and skip the corresponding comparisons.

The next block's first comparison row also determines which elements
lie below the upper interval boundary. If the source changes, `B_i`
becomes the next predecessor, so that row tests the elements of `B_i`.
If the source stays the same, `S_i` remains the predecessor, so the row
tests its elements. The other block is already below the next representative
in stable order. The last interval has no upper boundary.

Sorted inputs make the comparisons monotone along each row and column.
Adjacent XORs give one-hot insertion positions. Public offsets and source choices
are accumulated with XORs; only the validity bit needs a secret product per
candidate. Copied rows with zero predecessors from `B` are inactive, implementing
the lower interval mask without another key comparison. An absent copied block
contributes zero cross-comparison bits and follows every original row.
The output carries only the local offset, the choice of original/copied block,
and validity. One batched secret multiplexer then selects
the block ID for each output. Concatenating that ID and the offset reconstructs
the original index. No input-dependent addressing is used during these stages.

The broadcast reduces groups of eight leaves with Brent--Kung, applies a
Sklansky prefix to group endpoints, and distributes prefixes within groups.
For `L>8` blocks, this uses `log2(L)+3` AND layers, instead of `2*log2(L)-1`.
This concrete depth/work tradeoff increases the broadcast's gate count slightly.

Let `m` be the block size and `p` a row's position in its local merge.
Exactly `i` block representatives precede `B_i`. When the predecessor
exists, these include the predecessor itself, so the two source-local
block IDs sum to `i-1`. When it is absent, the dummy has ID zero and the
IDs sum to `i`. Every active row therefore has global rank

```
rank = m * (i - v_i) + p
```

For each public `i` and `p`, the shared bit `v_i` selects between two public
constants. Each party computes its XOR share locally. The low rank bits
encode the public within-block offset. Inactive ranks remain unopened.

## Stable extraction by a joint shuffle

The extraction primitive receives `N` XOR-shared validity bits and payloads.
The number `K` of valid rows is public; here `N=4n` and `K=2n`. It returns the
valid payloads, still XOR-shared, in their original relative order.

Its general interface obtains ranks as follows; the packed protocol instead
supplies the direct ranks above and omits steps 1 and 2.

1. Convert each validity bit to an arithmetic sharing using real OT. Each party
   computes its share of the inclusive prefix count minus one locally.
2. Convert the counts to XOR sharings with a batched addition circuit modulo
   `2^ceil(log2(K))`. Every valid rank lies in `[0,K)`; inactive ranks are unused.
3. Apply a fresh jointly random composed permutation to records containing the
   validity bit, rank, and payload. Each party contributes a private permutation.
4. Open the shuffled validity bits. Open ranks only at shuffled valid positions.
   Place each surviving payload share at its opened rank locally.

The protocol never opens a payload or an inactive rank. All correlations are
single-use, and the shuffle uses independent private randomness.

`Perm::randomize` uses `std::shuffle` with the cryptographic PRNG's
64-bit uniform random bit generator interface for both the extraction
shuffle and the block-permutation masks.

To justify the openings, work in the hybrid where the cryptographic PRNG supplies
uniform random words and the inherited OT, GMW, and permutation protocols are
their semi-honest ideal functionalities. For either corrupted
party, the honest party's private uniform permutation hides the original row
positions. For any input containing exactly `K` valid rows, the revealed result
is a uniform placement of the distinct labels `0,...,K-1` among `N` positions,
with all other positions labeled inactive. This distribution depends only on
`N,K`. A simulator samples that placement and simulates the shared payloads
consistently with the output shares. Composition and PRNG security then reduce
security to the inherited primitive assumptions. The implementation checks the public
cardinality and that the revealed ranks form a permutation of `[0,K)`.

Revealing inactive ranks would expose prefix-count information and invalidate
this argument. The implementation deliberately omits those ranks from both
parties' messages. A random shuffle followed by opening ranks at every position
would not be an equivalent protocol.

Compared with general radix compaction, this avoids ranking inactive rows,
the two-bin secret rank selection, and permutation derandomization. Online
non-GMW depth is bounded by nine one-way dependency steps: five for block
permutation derandomization/application, two for the
joint shuffle, and two for the openings. Add the reported GMW AND depth.

## Validation and measurements

`tests/packed_logstar_reference.py` independently checks 8,642 stable merges,
including exhaustive duplicate-key cases and random inputs. It also enumerates
all shuffle transcripts for every placement of two valid rows among four.
This exhaustive check illustrates the distribution argument; it does not
replace the argument or the inherited cryptographic assumptions.

The C++ self-test exercises random XOR shares, all six input patterns, block
sizes 2, 4, 8, and 16, and 1-, 32-, 64-, 127-, and 256-bit keys. It also retains
the general path's non-power-of-two and deeper-recursion cases. Separate real
cryptographic tests cover general stable extraction, including one active row,
all active rows, 32-bit payloads, and rejection of correlation reuse. The prefix
test covers five core-group settings, boundary sizes, and exhaustive controls.

Use `--plan` for public circuit counts. The benchmark checks the reconstructed
synthetic permutation against a stable plaintext merge after timing.
See the [stationary SPIN study](benchmarks/logstar/README.md) for measured
costs and the [Logstar guide](pi-logstar.md#build-and-run) for test commands.
