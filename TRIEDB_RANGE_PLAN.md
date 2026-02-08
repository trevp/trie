# Trie-DB Range Proof Extension

## Purpose

This document describes the design, implementation, and testing plan for range proofs using Parity's `trie-db` crate with explicit ordered keys. This is the foundational prerequisite for the unhashed-key migration approach described in `JMT_SDK_MIGRATION_PLAN_2.md` (Stage 1), replacing the JMT-based approach in `JMT_SDK_RANGE_PLAN.md`.

## Scope

This plan covers **read-path range proofs only**: proving that a set of key-value pairs is the complete contents of a key range in an authenticated trie. It does NOT cover:
- **Tracer / update proofs / RISC0 write-path** — the ff_jmt_tracer work explored write-path verification (frontier stack updater, root-only replay in RISC0). Switching to trie-db for range proofs does not address whether trie-db is suitable for the write-path pipeline. That is a separate evaluation.
- **Full migration** — this plan is a prerequisite gate. If it passes, the migration plan proceeds. If it fails, fall back to JMT point-reads-only.

## Approach: Spike Then Commit

This plan is structured as a **short spike followed by a go/no-go decision**, not an upfront commitment to trie-db. The design below is plausible but rests on assumptions about trie-db's `encode_compact`/`decode_compact` behavior that must be validated empirically before committing to the full switch.

**Key assumptions to validate in the spike:**

1. **Value authenticity through encode/decode.** The plan claims values embedded in trie nodes are authenticated by root hash verification. This requires that `encode_compact` preserves full leaf values, `decode_compact` reconstructs them faithfully, and root hash reconstruction re-hashes all nodes including values. If any of these are lazy or lossy, value tampering could go undetected.

2. **Structural completeness via iteration.** The plan claims that iterating a decoded partial trie catches missing keys (unresolved hash references cause iterator errors). This requires that the iterator eagerly resolves every in-range branch child. If the iterator skips unresolved children or treats hash-only references as empty subtrees, a malicious proof could omit keys.

3. **Performance characteristics.** Proof size and verification cost estimates are theoretical. Actual numbers depend on trie-db's encoding format, hash function, and the target environment.

**Spike deliverables** (before full implementation):
- S1. Build a minimal trie, generate a range proof, verify it. Confirm the round-trip works.
- S2. Run targeted adversarial tests: remove an interior branch node from the proof, confirm detection (see T21–T23).
- S3. Run value-tampering test: modify a leaf value in the encoded proof, confirm root hash mismatch (see T3).
- S4. Measure proof size and verification time on a 1000-key trie. Compare to JMT baseline.

**If the spike passes:** proceed with full implementation and go/no-go gate.
**If the spike fails:** abandon trie-db, continue with JMT range proofs or fall back to point-reads-only.

## Why Trie-DB Over JMT

JMT is a sparse binary Merkle trie over 256-bit keys. Using it with sequential integer keys (identity hasher) wastes ~96% of the proof depth on a shared zero-bit prefix:

| Property | JMT + identity hash | Trie-DB (Patricia) |
|----------|---------------------|--------------------|
| Trie type | Binary sparse (256-bit) | Hex Patricia (16-ary, extension nodes) |
| Proof depth (1000 seq keys) | 256 bit-level siblings | ~4 nibble-level nodes (extension compresses prefix) |
| Verification hashes | 256 | ~20 |
| Prefix compression | None (every zero bit is a level) | Extension nodes collapse shared prefix to 1 node |
| Key flexibility | Fixed 256-bit (requires identity hasher hack) | Arbitrary byte slices (natural fit for explicit keys) |
| Range proofs | Must build from scratch (boundary proof cross-checking) | Compact partial trie encoding — structurally simpler |

The Patricia trie's extension nodes eliminate the wasted common prefix that makes JMT inefficient for sequential keys. Proof verification is ~10x cheaper in hash operations.

## Design: Compact Partial Trie Range Proof

### Core Idea

A range proof is a **compact-encoded partial trie** — a subset of the full trie's nodes sufficient to verify a complete range of keys. The approach:

1. **Generation:** Iterate the trie over `[start, end]`, recording all accessed nodes via a `Recorder`. Compact-encode the recorded partial trie.
2. **Verification:** Decode the compact proof, verify the root hash, iterate `[start, end]` on the partial trie. If iteration succeeds without missing nodes, the returned key-value set is complete and authentic.

This is fundamentally simpler than the JMT boundary-proof approach because:
- No custom frontier subtree decomposition.
- No sub-trie hash reconstruction.
- No sibling-index mapping.
- Value binding should be automatic (values are embedded in trie nodes; root hash verification should authenticate them — **must be validated in spike S3**).
- Completeness should be structural (the partial trie either resolves all in-range branches or it doesn't — **must be validated in spike S2**).

### Why This Works

The compact-encoded partial trie preserves the trie's Merkle structure. When decoded:
- **Root hash reconstruction** succeeds only if all included nodes are authentic (unmodified from the full trie).
- **Iteration over [start, end]** traverses every branch within the range. At each branch node, every child whose key range overlaps `[start, end]` must be fully resolved (present in the partial trie). If any in-range child is only a hash reference (not resolved), the iterator errors — the proof is incomplete.

**Completeness guarantee:** If any key in `[start, end]` were omitted from the partial trie, the trie branch leading to that key would be unresolved (hash-only reference), and iteration would fail. If the proof tampered with any node, the root hash would not match.

### Proof Structure

```rust
/// Compact proof that a set of key-value pairs is the complete
/// contents of [start, end] in a trie with a given root hash.
pub struct RangeProof {
    /// Compact-encoded partial trie nodes (pre-order traversal).
    /// Produced by trie_db::encode_compact, decoded by decode_compact.
    encoded_nodes: Vec<Vec<u8>>,
}
```

This is intentionally minimal. The proof is just the compact-encoded node set. Key-value pairs are extracted during verification (not stored in the proof).

### Generation Algorithm

```
generate_range_proof(db, root, start, end) -> (items, RangeProof):

    // Step 1: Record accessed nodes during range iteration.
    Create Recorder.
    Build TrieDB with Recorder attached.

    // Step 2: Iterate [start, end], collecting key-value pairs.
    Let iter = trie.iter().
    If start is Some(s): iter.seek(s).
    Collect items while key <= end (or end is None).

    // Step 3: Record boundary structure.
    // Advance one step past end to capture the boundary node structure.
    // This ensures the verifier's iterator can cleanly terminate.
    Advance iter one more step (discard result, just record nodes).

    // Step 4: Record start boundary.
    // Look up start sentinel to capture the path structure before the range.
    trie.get(resolved_start).

    // Step 5: Build partial trie and encode compactly.
    Build MemoryDB from recorded nodes.
    Build TrieDB over partial MemoryDB.
    Let encoded_nodes = encode_compact(partial_trie).

    Return (items, RangeProof { encoded_nodes }).
```

Steps 3–4 ensure the partial trie contains enough structure for the verifier to prove the range boundaries are clean (no missing keys at the edges).

### Verification Algorithm

```
verify_range_proof(proof, expected_root, start, end) -> Result<Vec<(Key, Value)>>:

    // Step 1: Resolve bounds.
    Let resolved_start = start.unwrap_or(Key::MIN).
    Let resolved_end   = end.unwrap_or(Key::MAX).

    // Step 2: Decode compact proof into partial trie.
    Let (reconstructed_root, _) = decode_compact(proof.encoded_nodes).
    Require: reconstructed_root == expected_root.
    → Root match proves all included nodes are authentic.

    // Step 3: Iterate [resolved_start, resolved_end] on partial trie.
    Build TrieDB over decoded partial trie.
    Let iter = trie.iter().
    iter.seek(resolved_start).
    Let items = Vec::new().
    Loop:
        match iter.next():
            Some(Ok((key, value))):
                If key > resolved_end: break.  // past range
                items.push((key, value)).
            Some(Err(_)):
                → Missing node within or at boundary of range.
                → REJECT (proof incomplete).
            None:
                break.  // end of trie

    // Step 4: Key validity.
    For each item in items:
        Require: resolved_start <= item.key <= resolved_end.
    Require: items are sorted by key (strictly ascending).
    Require: no duplicate keys.

    // Step 5: Accept.
    Return Ok(items).
```

**Value binding (assumed, validate in spike S3):** Values are embedded in the trie's leaf nodes. Root hash verification (Step 2) should authenticate the entire node structure including values, because `decode_compact` reconstructs nodes and re-derives the root hash from their contents. If this holds, there is no separate value-hash check needed — values cannot be tampered with without changing the root hash. **This assumption must be confirmed by adversarial test T3 before relying on it.**

**Completeness (assumed, validate in spike S2):** If any key in `[start, end]` is missing from the partial trie, the iterator should encounter an unresolved hash reference and return `Err`. **This assumption must be confirmed by adversarial tests T21–T23 before relying on it.** Specifically: if `decode_compact` produces a partial DB where missing children are simply absent (not looked up until iteration touches them), then the iterator will error on access. But if `decode_compact` silently drops unreferenced subtrees or if the iterator treats missing nodes as empty, completeness would not hold.

### Verification Invariants (Mandatory)

The following invariants are **required** for a conforming implementation. Any violation is a verification failure:

1. **Root authenticity:** The decoded partial trie's root hash exactly matches the trusted root hash.
2. **Structural completeness:** Iteration over `[start, end]` succeeds without encountering any unresolved node references. Every in-range branch is fully resolved.
3. **Range containment:** Every returned key satisfies `resolved_start <= key <= resolved_end`.
4. **Sort order:** Returned keys are strictly ascending. No duplicates.
5. **Value authenticity:** Values are extracted from authenticated trie nodes. Root hash verification should guarantee this (no separate check needed), but this property must be confirmed by spike S3 / test T3.
6. **Boundary closure:** The iterator cleanly terminates past the range (returns a key > end, or None) without error, proving no missing boundary structure.

### Special Cases

| Case | Handling |
|------|----------|
| **Full tree** (start=None, end=None) | Both bounds resolve to sentinels `Key::MIN` / `Key::MAX`. Iterator starts at the beginning and runs to the end. Proof contains the entire trie. |
| **Open lower bound** (start=None) | Start resolves to `Key::MIN`. Iterator starts at the first key in the trie. |
| **Open upper bound** (end=None) | End resolves to `Key::MAX`. Iterator runs to the last key in the trie. |
| **Single key** (start=end=Some(k)) | Degenerates to a point proof. Iterator returns 0 or 1 items. Consider using `generate_proof`/`verify_proof` directly for efficiency. |
| **Empty range** (no keys in [start, end]) | Iterator immediately returns a key > end, or None. Result is empty. The proof still contains path structure proving the range is empty. |
| **Gaps** (deleted keys within range) | Only existing keys are returned. The trie structure correctly reflects deletions (branch nodes updated, leaf nodes removed). |

## Proof Size Analysis

For a Patricia trie with N total keys (8-byte big-endian u64) and a range returning R keys:

**Trie structure for sequential integers:**
- Extension node compresses the common prefix (e.g., 12 shared nibbles for keys 1–4095) into a single node (~20 bytes).
- Branch nodes below the extension: ~log₁₆(N) levels. For N=1000: ~3 levels, ~50 branch nodes.
- Leaf nodes: R leaves, each containing the key suffix + value.

**Compact encoding:** Child hashes for nodes that appear elsewhere in the proof are omitted, saving ~32 bytes per reference.

| Component | Estimated size (1000-key full tree) |
|-----------|--------------------------------------|
| Extension node | ~20 bytes |
| Branch nodes (~50) | ~50 × 200 bytes ≈ 10 KB |
| Leaf nodes (1000) | 1000 × (key_suffix + value_len) |
| **Proof overhead** (excluding values) | **~10 KB** |
| Leaf values (assuming 100-byte values) | ~100 KB |
| **Total** | **~110 KB** |

Compare to JMT: JMT's proof overhead was ~1.3 KB (256 mostly-null siblings), but required 256 hash operations for verification. Trie-DB's proof overhead is estimated at ~10 KB but requires only ~20 hash operations. The proof includes actual values (not just hashes), eliminating the separate value-binding check.

**These estimates are theoretical.** Spike deliverable S4 (T16/T17 at N=1000) will produce actual measurements. The comparison table below will be filled in during the spike:

| Metric | JMT (measured) | Trie-DB (estimated) | Trie-DB (spike actual) |
|--------|----------------|---------------------|------------------------|
| Proof overhead (1000 keys) | ~1.3 KB | ~10 KB | TBD |
| Verification hashes | ~256 | ~20 | TBD |
| Verify time (1000 keys) | TBD | TBD | TBD |
| Total proof size (100-byte values) | ~65 KB | ~110 KB | TBD |

**For a 100-key page of a 10000-key tree:**
- Proof overhead: ~5 KB (branch nodes for the page boundaries)
- Leaf values: 100 × value_size
- Total dominated by leaf data

## API

### Key Type

```rust
/// Explicit 8-byte big-endian tree key.
/// Represents a row ID as a fixed-width, order-preserving byte encoding.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key([u8; 8]);

impl Key {
    /// Minimum key (all zeros). Reserved as start sentinel.
    /// Must never be used as a row ID.
    pub const MIN: Key = Key([0x00; 8]);

    /// Maximum key (all 0xFF). Reserved as end sentinel.
    /// Must never be used as a row ID.
    pub const MAX: Key = Key([0xFF; 8]);

    /// Construct from a u64 row ID. Encodes as big-endian.
    pub fn from_id(id: u64) -> Self {
        Key(id.to_be_bytes())
    }

    /// Extract the u64 row ID.
    pub fn to_id(self) -> u64 {
        u64::from_be_bytes(self.0)
    }

    /// Construct from an exact 8-byte slice. Rejects other lengths.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, KeyError> {
        let arr: [u8; 8] = bytes.try_into().map_err(|_| KeyError::InvalidLength)?;
        Ok(Key(arr))
    }

    /// Borrow as byte slice (for trie insertion/lookup).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
```

**Why 8 bytes, not 32:** Trie-DB keys are arbitrary byte slices. Key length determines trie depth (in nibbles): 8 bytes = 16 nibbles max depth, 32 bytes = 64 nibbles. Shorter keys give shallower tries, smaller proofs, and faster verification. Since row IDs are u64, 8 bytes is the natural width.

### RangeProof Sentinels

```rust
impl RangeProof {
    /// Start sentinel: alias for Key::MIN.
    pub const START_SENTINEL: Key = Key::MIN;
    /// End sentinel: alias for Key::MAX.
    pub const END_SENTINEL: Key = Key::MAX;
}
```

### TrieLayout Configuration

```rust
use hash_db::Hasher;
use trie_db::{TrieLayout, NodeCodec};

/// Trie layout for explicit-key trees.
/// Uses extension nodes for prefix compression and SHA-256 for commitment.
pub struct ExplicitKeyLayout;

impl TrieLayout for ExplicitKeyLayout {
    const USE_EXTENSION: bool = true;
    const ALLOW_EMPTY: bool = false;
    const MAX_INLINE_VALUE: Option<u32> = None;
    type Hash = Sha256Hasher;  // or Blake2bHasher
    type Codec = ReferenceNodeCodec<Sha256Hasher>;
}
```

The hasher (SHA-256, Blake2b, etc.) is used **only for internal node commitment** — never for key derivation. Keys are explicit byte slices passed directly to the trie.

### Range Proof Generation

```rust
/// Generate a range proof for all keys in [start, end].
///
/// Returns the key-value pairs found and a compact proof.
/// `start = None` → open lower bound (from first key in trie).
/// `end = None`   → open upper bound (through last key in trie).
pub fn generate_range_proof<L: TrieLayout>(
    db: &impl HashDBRef<L::Hash, DBValue>,
    root: &TrieHash<L>,
    start: Option<&Key>,
    end: Option<&Key>,
) -> Result<(Vec<(Key, Vec<u8>)>, RangeProof)>;
```

### Range Proof Verification

```rust
impl RangeProof {
    /// Verify that the proof is a complete and authentic representation
    /// of all keys in [start, end] for the trie with the given root hash.
    ///
    /// Returns the verified key-value pairs extracted from the proof.
    /// Values are authenticated by the root hash (embedded in trie nodes).
    ///
    /// `start = None` → Key::MIN sentinel (open lower bound).
    /// `end = None`   → Key::MAX sentinel (open upper bound).
    pub fn verify<L: TrieLayout>(
        &self,
        expected_root: &TrieHash<L>,
        start: Option<&Key>,
        end: Option<&Key>,
    ) -> Result<Vec<(Key, Vec<u8>)>>;
}
```

**Value binding is implicit (pending spike validation):** Unlike the JMT plan where `verify` took a separate `values` parameter and checked `H::hash(value) == leaf.value_hash`, the trie-db approach embeds values directly in the trie structure. Root hash verification should authenticate the entire node tree including values. The verified items returned by `verify` are extracted from authenticated nodes — no separate binding step needed. **If spike S3 reveals that `encode_compact`/`decode_compact` does not fully re-verify values through the root hash, an explicit value-hash check must be added to the verification algorithm.**

## Key Encoding Contract (Normative)

The correctness of range proofs over ordered keys depends on a canonical key encoding. The following rules are **hard requirements**, not guidelines.

### Rules

1. **Fixed-width big-endian encoding.** Every key is encoded as exactly 8 bytes (big-endian `u64`). This is the `Key` type above. No variable-length encoding, no padding beyond the natural 8 bytes.

2. **Server-only ID assignment.** Row IDs are assigned exclusively by the server using a monotonically increasing counter (auto-increment). Clients never choose or propose IDs.

3. **No key reuse.** Once an ID is assigned, it is never reassigned to a different row, even after deletion. The counter only moves forward.

4. **Sentinel exclusion.** `Key::MIN` (`[0x00; 8]`, ID 0) and `Key::MAX` (`[0xFF; 8]`, ID 2⁶⁴-1) are reserved for open-bound range proofs. Valid IDs start at 1, so `Key::MIN` is unreachable. `Key::MAX` (u64::MAX) is reserved and must never be assigned.

5. **Single canonical encoding.** There is exactly one valid byte representation for each ID. Implementations must not accept alternative encodings (e.g., variable-length, little-endian, or different widths).

### Ordering Property

Big-endian u64 encoding preserves numeric order in lexicographic (and thus trie) order:
- `Key::from_id(1)` → `[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]`
- `Key::from_id(2)` → `[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02]`
- `Key::from_id(1000)` → `[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xE8]`

The sentinels `Key::MIN` (= 0) and `Key::MAX` (= 2⁶⁴-1) bracket all valid keys.

### Trie Shape for Sequential Keys

For 1000 sequential keys (IDs 1–1000) in a hex Patricia trie with 8-byte big-endian keys:
- **Nibble path:** each 8-byte key = 16 nibbles.
- **Common prefix:** first 12 nibbles are all zero (keys 1–4095 share `0x000000000000` = 6 zero bytes = 12 nibbles).
- **Extension node:** single node compresses the 12-nibble prefix.
- **Branching:** last 4 nibbles (2 bytes) = 3 levels of branch nodes.
- **Total depth:** 1 extension + ~3 branch levels + leaves = ~5 node traversals per proof.

This is a ~50x reduction in verification depth compared to JMT's 256-level binary trie.

## Test Plan

### Unit Tests (Range Proof Correctness)

**T1. Round-trip verification:**
- Build a trie with N sequential keys (N = 10, 100, 1000).
- For each: generate range proof for `[a, b]`, verify against root hash.
- Vary: `[1, N]` (full tree), `[k, k]` (single key), `[N/4, 3N/4]` (middle), `[1, 10]` (left edge), `[N-10, N]` (right edge).

**T2. Completeness (removed leaf):**
- Generate range proof for `[a, b]`.
- Tamper with the proof by removing the encoded node for a specific leaf within the range.
- Verify must fail (either root hash mismatch or iteration error).
- Record WHICH failure mode triggers (root mismatch vs. iteration error) — this documents trie-db's detection path.

**T3. Soundness (tampered values):**
- Generate range proof for `[a, b]`.
- Tamper with a leaf value in the encoded nodes.
- Verify must fail (root hash mismatch).

**T4. Tampered proof rejection:**
- Flip a bit in one encoded node → verify must fail.
- Truncate the encoded nodes list → verify must fail.
- Reorder encoded nodes → verify must fail (compact decoding fails or root mismatch).

**T5. Empty range:**
- Query `[a, b]` where no keys exist in the range.
- Proof must verify, returning empty item set.

**T6. Non-existent boundaries:**
- Range `[a, b]` where `a` and/or `b` don't exist as keys in the trie.
- Verify must pass, returning keys within (a, b) that exist.

**T7. Gaps (deleted keys):**
- Insert keys 1–100, delete keys 50–60.
- Range proof for `[1, 100]` should return 90 key-value pairs.
- Verify must pass.

**T8. Single-key range:**
- `[k, k]` for existing key → one item returned.
- `[k, k]` for non-existing key → zero items returned.

### Unit Tests (Key Encoding)

**T9. Ordering preservation:**
- Encode integers 1 through 10000 with `Key::from_id`.
- Verify resulting byte representations are in strictly ascending lexicographic order.

**T10. Round-trip through trie:**
- Build a trie with `Key::from_id` keys 1–100.
- `trie.get(Key::from_id(i).as_bytes())` returns correct value for each i.

**T11. Key boundaries and sentinel exclusion:**
- `Key::from_id(1)` is the minimum valid key.
- `Key::from_id(u64::MAX - 1)` is the maximum valid key.
- `Key::MIN` (ID 0) and `Key::MAX` (ID u64::MAX) are sentinels, never used as row IDs.
- Verify `Key::MIN < Key::from_id(1)` and `Key::from_id(u64::MAX - 1) < Key::MAX` in byte order.

### Integration Tests

**T12. Full-stack range proof with sequential keys:**
- Build trie with keys 1–1000, each with a distinct value.
- Generate range proof for `[100, 200]`.
- Verify returns exactly keys 100–200 with correct values.

**T13. Pagination simulation:**
- Build trie with 10000 keys.
- Prove pages: `[1, 100]`, `[101, 200]`, ..., `[9901, 10000]`.
- Each page proof verifies independently.
- Union of all page results = full key set.

**T14. Scope tree simulation (open bounds):**
- Build trie with 500 sequential keys.
- Full-tree range proof with `start=None, end=None`.
- Verify returns all 500 key-value pairs.

**T15. After mutations:**
- Build trie, generate range proof, verify.
- Insert new keys within the range and commit.
- Generate new range proof at new root.
- New proof verifies; old proof fails (root mismatch).

### Performance Tests

**T16. Proof size measurement:**
- For tree sizes 100, 1000, 10000, 100000:
  - Measure serialized proof size for full-tree range proof.
  - Measure serialized proof size for 100-key range proof.
  - Report proof overhead (total size minus leaf value data).

**T17. Generation and verification latency:**
- For tree sizes 100, 1000, 10000:
  - Measure `generate_range_proof` time.
  - Measure `RangeProof::verify` time.
  - Compare to `generate_proof`/`verify_proof` (point proof for single key) as baseline.

**T18. WASM verification (out of scope for go/no-go):**
- Compile `RangeProof::verify` to `wasm32-unknown-unknown`.
- Run T1 test vectors in WASM.
- Verify correct results.
- **Note:** Per prior decision, T18 is not a go/no-go gate for this run.

### Adversarial Tests

**T19. Proof for wrong root:**
- Generate a valid range proof.
- Verify against a different root hash.
- Must fail.

**T20. Proof from different trie:**
- Build two tries with different contents but overlapping key ranges.
- Generate proof from trie A, verify against trie B's root.
- Must fail.

### Targeted Adversarial Tests (Spike Validation)

These tests validate the core assumptions that the spike must confirm before proceeding to full implementation.

**T21. Missing interior branch node (structural completeness):**
- Build trie with keys 1–1000.
- Generate range proof for `[1, 1000]`.
- Identify an interior branch node in the encoded proof (not a leaf, not the root) — specifically one whose subtree contains ~100 keys in the middle of the range.
- Remove that single encoded node from the proof.
- Verify must fail. Record the failure mode:
  - Root hash mismatch during `decode_compact` → **eager detection** (best case).
  - Iterator error during range traversal → **lazy detection** (acceptable).
  - Verification passes with missing keys → **FATAL: structural completeness assumption is broken.** Abandon trie-db approach.

**T22. Missing interior branch at range boundary:**
- Build trie with keys 1–1000.
- Generate range proof for `[400, 600]`.
- Remove the branch node closest to the boundary (the node that separates in-range keys from out-of-range keys).
- Verify must fail. This tests whether boundary structure is properly captured and verified.

**T23. Value substitution through encode/decode (value authenticity):**
- Build trie with keys 1–100, each with a known value.
- Generate range proof.
- Decode the compact proof into a partial DB.
- Directly modify one value in the partial DB (change the bytes stored for a leaf node).
- Re-encode the tampered partial DB using `encode_compact`.
- Verify the tampered proof against the original root.
- Must fail (root hash mismatch). If this passes, value binding through root hash verification does not hold, and an explicit value-hash check must be added to the verifier.

## Go/No-Go Gates

### Gate 1: Spike (do this first)

The spike validates the core assumptions before investing in full implementation. **All must pass:**

1. **Round-trip (S1):** T1 passes for at least N=100. Basic generate → verify works.
2. **Structural completeness (S2):** T21 and T22 pass. Missing interior nodes are detected. Record the detection mode (eager vs. lazy).
3. **Value authenticity (S3):** T3 and T23 pass. Tampered values cause root hash mismatch.
4. **Performance baseline (S4):** T16 and T17 for N=1000. Record actual proof size and verification time. Compare to JMT baseline numbers.

**If Gate 1 fails:** Abandon trie-db. Continue with JMT range proofs or fall back to point-reads-only.
**If Gate 1 passes:** Proceed to full implementation and Gate 2.

### Gate 2: Full (before proceeding to Stage 2)

All of the following must pass:

1. **Correctness:** T1–T8 (range proof) and T9–T11 (key encoding) pass.
2. **Integration:** T12–T15 pass.
3. **Proof size:** T16 shows proof overhead is < 50 KB for trees up to 10000 keys (excluding leaf value data).
4. **Performance:** T17 shows verification latency is < 2x point-proof verification per leaf (amortized).
5. **Adversarial:** T19–T23 pass.

**T18 (WASM) is tracked but not a gate for this run.**

**If Gate 2 fails:** Fall back to `JMT_SDK_MIGRATION_PLAN.md` (point-reads-only approach with API contraction).

## Implementation Notes

### Dependencies

```toml
[dependencies]
trie-db = "0.31"
hash-db = "0.16"
memory-db = "0.34"
reference-trie = "0.29"   # reference TrieLayout for development/testing
sha2 = "0.10"             # SHA-256 Hasher implementation (or use blake2)
```

### Where to Implement

New crate or module alongside the backend. The extensions are:
- `key.rs` — `Key` type, encoding, sentinels.
- `layout.rs` — `ExplicitKeyLayout` (TrieLayout configuration).
- `hasher.rs` — `Sha256Hasher` implementing `hash_db::Hasher`.
- `range_proof.rs` — `RangeProof` struct, `generate_range_proof`, `verify` method.
- `tests/` — T1–T20.

### Implementation Order

**Phase 1: Spike (Gate 1)**

1. **`Sha256Hasher`** (~30 lines). Implement `hash_db::Hasher` using the `sha2` crate.
2. **`Key` type** (~50 lines). `Key`, `Key::from_id`, `Key::MIN/MAX`, `try_from_slice`.
3. **`ExplicitKeyLayout`** (~20 lines). TrieLayout wiring.
4. **`generate_range_proof`** (~80 lines). Recorder + iteration + compact encoding.
5. **`RangeProof::verify`** (~60 lines). Compact decoding + iteration + root check.
6. **Spike tests** (~150 lines). T1 (N=100), T3, T16/T17 (N=1000), T21, T22, T23.
7. **Evaluate Gate 1.** Stop here if any spike test fails.

**Phase 2: Full implementation (Gate 2)**

8. **Remaining tests** (~300–450 lines). T2, T4–T15, T19–T20.
9. **Edge case hardening.** Any issues discovered in Phase 1.
10. **Evaluate Gate 2.**

### Estimated Scope

- Hasher + Key + Layout: ~100 lines.
- Range proof generation: ~80 lines.
- Range proof verification: ~60 lines.
- Tests: ~400–600 lines.
- **Total: ~650–850 lines of Rust.**

### Key Differences from JMT Range Plan

| Aspect | JMT Range Plan | This Plan |
|--------|---------------|-----------|
| Proof type | Custom `RangeProof` with two boundary `SparseMerkleProof`s | Compact-encoded partial trie (uses trie-db's `encode_compact`) |
| Verification | 8-step algorithm with frontier subtree decomposition, sibling-index mapping, sub-trie hash reconstruction | Decode + iterate + root hash check |
| Value binding | Explicit: caller passes values, verifier checks `H::hash(value) == leaf.value_hash` | Implicit: values embedded in trie nodes, authenticated by root hash |
| Key model | Identity hasher (weakens tree security) | Explicit `Key` type, cryptographic hasher used only for commitment |
| Proof depth | 256 bit-level siblings | ~16 nibble-level nodes (8-byte keys), compressed by extensions |
| Verify hashes | ~256 | ~20 |
| New code in tree crate | ~600 lines (custom proof logic) | ~140 lines (thin wrapper over trie-db primitives) |
| Write-path / tracer | Explored (ff_jmt_tracer) | Not covered (separate evaluation needed) |
