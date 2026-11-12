//! Exact byte cost of the LZ4 block grammar.

/// Extension bytes for a length field value `x`: 0 below 15, then one byte
/// per 255 plus the mandatory terminator.
pub(crate) fn ext_len(x: u64) -> u64 {
    if x < 15 { 0 } else { 1 + (x - 15) / 255 }
}

/// Sequence with `lit` literals and a match of `mlen` bytes.
pub(crate) fn sequence_cost(lit: u64, mlen: u64) -> u64 {
    debug_assert!(mlen >= 4);
    lit + 3 + ext_len(lit) + ext_len(mlen - 4)
}

/// Final literal-only sequence.
pub(crate) fn final_cost(tail: u64) -> u64 {
    tail + 1 + ext_len(tail)
}
