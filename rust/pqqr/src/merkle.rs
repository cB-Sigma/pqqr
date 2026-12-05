//! RFC 6962 Merkle trees and the subtrees of
//! draft-ietf-plants-merkle-tree-certs: [start, end) is a subtree when start
//! is a multiple of the smallest power of two not below end-start.

use sha2::{Digest, Sha256};

/// A SHA-256 hash.
pub type Hash = [u8; 32];

pub(crate) fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The hash of a leaf: SHA-256(0x00 || data).
pub(crate) fn record_hash(data: &[u8]) -> Hash {
    sha256(&[&[0], data])
}

/// The hash of an interior node: SHA-256(0x01 || left || right).
pub(crate) fn node_hash(l: &Hash, r: &Hash) -> Hash {
    sha256(&[&[1], l, r])
}

const MAX_SIZE: u64 = 1 << 62;

/// Reports whether [start, end) is a non-empty subtree.
pub fn valid_subtree(start: u64, end: u64) -> bool {
    if end <= start || end - start > MAX_SIZE || start > MAX_SIZE {
        return false;
    }
    start & (bit_ceil(end - start) - 1) == 0
}

/// The smallest power of two not below n, for n >= 1.
fn bit_ceil(n: u64) -> u64 {
    n.next_power_of_two()
}

/// The largest power of two below n, for n >= 2.
pub(crate) fn split(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

/// The subtrees whose hashes prove record n is in [lo, hi), from the record
/// up.
pub(crate) fn siblings(mut lo: u64, mut hi: u64, n: u64) -> Vec<(u64, u64)> {
    let mut path = Vec::new();
    while hi - lo > 1 {
        let k = split(hi - lo);
        if n < lo + k {
            path.push((lo + k, hi));
            hi = lo + k;
        } else {
            path.push((lo, lo + k));
            lo += k;
        }
    }
    path.reverse();
    path
}

/// The number of hashes in a proof that record n is in [start, end).
pub(crate) fn proof_len(start: u64, end: u64, n: u64) -> usize {
    siblings(start, end, n).len()
}

/// The hash of [start, end) that a proof makes of record n with hash h.
pub(crate) fn record_root(proof: &[Hash], start: u64, end: u64, n: u64, mut h: Hash) -> Option<Hash> {
    if !valid_subtree(start, end) || n < start || n >= end {
        return None;
    }
    let path = siblings(start, end, n);
    if path.len() != proof.len() {
        return None;
    }
    for (s, p) in path.iter().zip(proof) {
        h = if s.0 > n { node_hash(&h, p) } else { node_hash(p, &h) };
    }
    Some(h)
}

/// The at most two subtrees that together cover the records [start, end),
/// the left one possibly starting before start.
pub fn cover_interval(start: u64, end: u64) -> Vec<(u64, u64)> {
    if end <= start {
        return vec![];
    }
    if end - start == 1 {
        return vec![(start, end)];
    }
    let last = end - 1;
    let d = 63 - (start ^ last).leading_zeros();
    let mid = last & !((1u64 << d) - 1);
    let mask = (1u64 << d) - 1;
    let j = 64 - (!start & mask).leading_zeros();
    let left = if j == 64 { 0 } else { start & !((1u64 << j) - 1) };
    vec![(left, mid), (mid, end)]
}

/// A Merkle tree held whole in memory: every complete subtree's hash, level
/// by level. levels[k][i] is the hash of records [i<<k, (i+1)<<k).
#[derive(Default, Clone)]
pub(crate) struct Tree {
    pub(crate) levels: Vec<Vec<Hash>>,
}

impl Tree {
    pub(crate) fn size(&self) -> u64 {
        self.levels.first().map_or(0, |l| l.len() as u64)
    }

    pub(crate) fn push(&mut self, leaf: Hash) {
        if self.levels.is_empty() {
            self.levels.push(Vec::new());
        }
        self.levels[0].push(leaf);
        let mut k = 0;
        while self.levels[k].len() % 2 == 0 {
            let n = self.levels[k].len();
            let h = node_hash(&self.levels[k][n - 2], &self.levels[k][n - 1]);
            if self.levels.len() == k + 1 {
                self.levels.push(Vec::new());
            }
            self.levels[k + 1].push(h);
            k += 1;
        }
    }

    /// The hash of the records [lo, hi): the largest complete subtrees from
    /// the left, folded from the right.
    pub(crate) fn range_hash(&self, mut lo: u64, hi: u64) -> Hash {
        let mut parts = Vec::new();
        loop {
            let n = hi - lo;
            if n.is_power_of_two() {
                let k = n.trailing_zeros() as usize;
                parts.push(self.levels[k][(lo >> k) as usize]);
                break;
            }
            let k = split(n);
            let level = k.trailing_zeros() as usize;
            parts.push(self.levels[level][(lo >> level) as usize]);
            lo += k;
        }
        let mut h = parts.pop().unwrap();
        while let Some(l) = parts.pop() {
            h = node_hash(&l, &h);
        }
        h
    }

    pub(crate) fn root(&self) -> Hash {
        if self.size() == 0 {
            sha256(&[])
        } else {
            self.range_hash(0, self.size())
        }
    }

    pub(crate) fn prove(&self, start: u64, end: u64, n: u64) -> Vec<Hash> {
        siblings(start, end, n).iter().map(|&(a, b)| self.range_hash(a, b)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover() {
        for s in 0..200u64 {
            for e in s + 1..400 {
                let cv = cover_interval(s, e);
                assert!(cv.iter().all(|c| valid_subtree(c.0, c.1)), "{s} {e} {cv:?}");
                assert_eq!(cv.last().unwrap().1, e);
                assert!(cv[0].0 <= s);
                if cv.len() == 2 {
                    assert_eq!(cv[0].1, cv[1].0);
                }
            }
        }
        assert!(!valid_subtree(3, 5) && !valid_subtree(4, 4) && valid_subtree(4, 6));
    }

    #[test]
    fn proofs() {
        let mut t = Tree::default();
        for i in 0..300u64 {
            t.push(record_hash(&i.to_be_bytes()));
        }
        for (s, e) in [(0, 256), (256, 300), (288, 296), (0, 1), (299, 300)] {
            assert!(valid_subtree(s, e));
            let root = t.range_hash(s, e);
            for n in s..e {
                let p = t.prove(s, e, n);
                assert_eq!(p.len(), proof_len(s, e, n));
                assert_eq!(record_root(&p, s, e, n, t.levels[0][n as usize]), Some(root));
            }
        }
    }
}
