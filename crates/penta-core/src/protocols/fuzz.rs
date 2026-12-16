//! The values a fuzz run puts in one field: a small, fixed set that tries what parsers most
//! often get wrong (empty, integer edges, bit flips, too long, format strings). No mutation
//! engine and no randomness: the same field gives the same cases.

/// Most cases one field gets.
pub const MAX_CASES: usize = 128;
/// The longest value a case sends.
const MAX_VALUE_BYTES: usize = 8 * 1024;

/// One value to put in the field, and what it tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub label: String,
    pub value: Vec<u8>,
}

/// The cases for a field whose current bytes are `original`.
#[must_use]
pub fn cases(original: &[u8]) -> Vec<Case> {
    let w = original.len().max(1);
    let mut out: Vec<Case> = Vec::new();
    let mut add = |label: String, value: Vec<u8>| {
        if value.len() <= MAX_VALUE_BYTES
            && value != original
            && !out.iter().any(|c| c.value == value)
        {
            out.push(Case { label, value });
        }
    };
    add("empty".into(), Vec::new());
    if w <= MAX_VALUE_BYTES {
        add("all zero".into(), vec![0; w]);
        add("all 0xff".into(), vec![0xff; w]);
    }
    if w <= 8 {
        let bits = 8 * w as u32;
        let max = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let half = 1u64 << (bits - 1);
        for (label, v) in [
            ("one", 1u64),
            ("signed max", half - 1),
            ("signed min", half),
            ("unsigned max minus one", max.wrapping_sub(1)),
        ] {
            let be = v.to_be_bytes()[8 - w..].to_vec();
            let mut le = be.clone();
            le.reverse();
            add(format!("{label} (big endian)"), be);
            add(format!("{label} (little endian)"), le);
        }
    }
    for bit in 0..(8 * w)
        .min(32)
        .min(if w <= MAX_VALUE_BYTES { usize::MAX } else { 0 })
    {
        let mut v = original.to_vec();
        if v.is_empty() {
            v.push(0);
        }
        v[bit / 8] ^= 1 << (bit % 8);
        add(format!("flip bit {bit}"), v);
    }
    for n in [w.saturating_mul(2), w.saturating_mul(16), 256, 4096] {
        // Checked before the buffer is made: a long field must not allocate what it then drops.
        if n <= MAX_VALUE_BYTES {
            add(format!("{n} bytes of A"), vec![b'A'; n]);
        }
    }
    add("format string".into(), b"%s%s%s%s%n".to_vec());
    add("path traversal".into(), b"../../../../etc/passwd".to_vec());
    add("NUL inside".into(), b"A\0B".to_vec());
    out.truncate(MAX_CASES);
    out
}
