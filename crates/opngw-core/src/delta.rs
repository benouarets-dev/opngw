//! Byte deltas between configuration snapshots (sync API, ADR-0010 addendum).
//!
//! The signature always covers the full snapshot bytes; a delta only tells a node how to rebuild
//! those bytes from the snapshot it already runs. The node verifies the signature over the result,
//! so a wrong or forged delta cannot produce an accepted configuration.

use std::time::{Duration, Instant};

use similar::{Algorithm, DiffTag, capture_diff_slices_deadline};

/// Upper bound of a rebuilt snapshot (same order as the sync API's message limit).
pub const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
/// Time budget for computing one delta; after it the diff gets coarser, never wrong.
const DIFF_DEADLINE: Duration = Duration::from_millis(200);

/// One step of rebuilding the new bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Copy `len` bytes of the base starting at `offset`.
    Copy {
        /// Offset in the base.
        offset: usize,
        /// Length.
        len: usize,
    },
    /// Insert these bytes.
    Insert(Vec<u8>),
}

/// Splits compact JSON after structural characters, so that a change to one value only touches a
/// few segments.
fn segments(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, b) in bytes.iter().enumerate() {
        if matches!(b, b',' | b'{' | b'}' | b'[' | b']') {
            out.push(&bytes[start..=i]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}

/// Operations that turn `base` into `new`.
#[must_use]
pub fn diff(base: &[u8], new: &[u8]) -> Vec<Op> {
    let old_segments = segments(base);
    let new_segments = segments(new);
    // Byte offset of every old segment (plus the end).
    let mut offsets = Vec::with_capacity(old_segments.len() + 1);
    let mut position = 0;
    for s in &old_segments {
        offsets.push(position);
        position += s.len();
    }
    offsets.push(position);
    let deadline = Instant::now() + DIFF_DEADLINE;
    let mut ops: Vec<Op> = Vec::new();
    for op in capture_diff_slices_deadline(
        Algorithm::Myers,
        &old_segments,
        &new_segments,
        Some(deadline),
    ) {
        let (tag, old, new_range) = op.as_tag_tuple();
        match tag {
            DiffTag::Equal => {
                let (offset, end) = (offsets[old.start], offsets[old.end]);
                match ops.last_mut() {
                    Some(Op::Copy { offset: o, len }) if *o + *len == offset => {
                        *len += end - offset;
                    }
                    _ => ops.push(Op::Copy {
                        offset,
                        len: end - offset,
                    }),
                }
            }
            DiffTag::Delete => {}
            DiffTag::Insert | DiffTag::Replace => {
                let bytes = new_segments[new_range].concat();
                match ops.last_mut() {
                    Some(Op::Insert(existing)) => existing.extend(bytes),
                    _ => ops.push(Op::Insert(bytes)),
                }
            }
        }
    }
    ops
}

/// Bytes a delta transfers (inserted bytes plus a small cost per copy).
#[must_use]
pub fn size(ops: &[Op]) -> usize {
    ops.iter()
        .map(|op| match op {
            Op::Copy { .. } => 12,
            Op::Insert(bytes) => bytes.len() + 4,
        })
        .sum()
}

/// Rebuilds the new bytes.
///
/// # Errors
///
/// Returns an error if a copy lies outside the base or the result exceeds [`MAX_SNAPSHOT`].
pub fn apply(base: &[u8], ops: &[Op]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for op in ops {
        let piece = match op {
            Op::Copy { offset, len } => offset
                .checked_add(*len)
                .and_then(|end| base.get(*offset..end))
                .ok_or("delta copies outside the base snapshot")?,
            Op::Insert(bytes) => bytes.as_slice(),
        };
        if out.len() + piece.len() > MAX_SNAPSHOT {
            return Err("delta result exceeds the snapshot limit".into());
        }
        out.extend_from_slice(piece);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuilds_the_new_bytes_with_a_small_delta() {
        let routes: Vec<String> = (0..500)
            .map(|i| format!(r#"{{"id":"r{i}","prefix":"/api/{i}","pool":"p{}"}}"#, i % 7))
            .collect();
        let base = format!(r#"{{"version":41,"routes":[{}]}}"#, routes.join(","));
        let mut changed = routes.clone();
        changed[250] = r#"{"id":"r250","prefix":"/changed","pool":"p9"}"#.into();
        changed.remove(10);
        changed.push(r#"{"id":"new","prefix":"/new","pool":"p1"}"#.into());
        let new = format!(r#"{{"version":42,"routes":[{}]}}"#, changed.join(","));
        let ops = diff(base.as_bytes(), new.as_bytes());
        assert_eq!(apply(base.as_bytes(), &ops).unwrap(), new.as_bytes());
        assert!(
            size(&ops) * 20 < new.len(),
            "delta {} for {} bytes",
            size(&ops),
            new.len()
        );
    }

    #[test]
    fn handles_empty_and_unrelated_inputs() {
        for (base, new) in [
            ("", "{}"),
            ("{}", ""),
            ("abc", "xyz"),
            ("{\"a\":1}", "{\"a\":1}"),
        ] {
            let ops = diff(base.as_bytes(), new.as_bytes());
            assert_eq!(apply(base.as_bytes(), &ops).unwrap(), new.as_bytes());
        }
    }

    #[test]
    fn rejects_copies_outside_the_base() {
        assert!(apply(b"abc", &[Op::Copy { offset: 2, len: 5 }]).is_err());
        assert!(
            apply(
                b"abc",
                &[Op::Copy {
                    offset: usize::MAX,
                    len: 2
                }]
            )
            .is_err()
        );
    }
}
