//! Keyed `BLAKE3` binary Merkle tree supporting $O(\log N)$ inclusion proofs against server rollback/tampering.

use crate::{kdf::DerivedKey, memory::ct_eq};

pub const DIGEST_LEN: usize = 32;

/// Computes the domain-separated leaf commitment for one vault item revision.
pub fn merkle_leaf_hash(
    merkle_key: &DerivedKey,
    item_id: &[u8],
    revision: u64,
    envelope_mac: &[u8],
) -> [u8; DIGEST_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(merkle_key.as_bytes());
    hasher.update(b"otter:merkle-leaf:");
    hasher.update(&(item_id.len() as u32).to_be_bytes());
    hasher.update(item_id);
    hasher.update(&revision.to_be_bytes());
    hasher.update(&(envelope_mac.len() as u32).to_be_bytes());
    hasher.update(envelope_mac);
    *hasher.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProofStep {
    pub sibling: [u8; DIGEST_LEN],
    /// `true` if `sibling` sits on the right of the current node, `false` if left.
    pub sibling_on_right: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub steps: Vec<MerkleProofStep>,
}

/// Binary Merkle tree built over ordered `BLAKE3` item leaf digests.
pub struct MerkleTree {
    levels: Vec<Vec<[u8; DIGEST_LEN]>>,
}

impl MerkleTree {
    pub fn build(merkle_key: &DerivedKey, leaves: &[[u8; DIGEST_LEN]]) -> Self {
        let key = *merkle_key.as_bytes();
        if leaves.is_empty() {
            let empty_root = *blake3::Hasher::new_keyed(&key)
                .update(b"otter:merkle-empty")
                .finalize()
                .as_bytes();
            return Self {
                levels: vec![vec![empty_root]],
            };
        }

        let mut levels = Vec::new();
        levels.push(leaves.to_vec());

        while levels.last().is_some_and(|lvl| lvl.len() > 1) {
            let current = levels.last().expect("non-empty levels");
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for pair in current.chunks(2) {
                if pair.len() == 2 {
                    next.push(hash_pair(&key, &pair[0], &pair[1]));
                } else {
                    // Odd leaf duplicates itself at node boundary unambiguously with node tag.
                    next.push(hash_pair(&key, &pair[0], &pair[0]));
                }
            }
            levels.push(next);
        }

        Self { levels }
    }

    pub fn root(&self) -> [u8; DIGEST_LEN] {
        self.levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or([0u8; DIGEST_LEN])
    }

    pub fn prove_inclusion(&self, leaf_index: usize) -> Option<MerkleProof> {
        let leaf_level = self.levels.first()?;
        if leaf_index >= leaf_level.len() {
            return None;
        }
        let mut idx = leaf_index;
        let mut steps = Vec::with_capacity(self.levels.len().saturating_sub(1));

        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            let is_left = idx.is_multiple_of(2);
            let sibling_idx = if is_left {
                if idx + 1 < level.len() {
                    idx + 1
                } else {
                    idx
                }
            } else {
                idx - 1
            };
            steps.push(MerkleProofStep {
                sibling: level[sibling_idx],
                sibling_on_right: is_left,
            });
            idx /= 2;
        }

        Some(MerkleProof { leaf_index, steps })
    }
}

/// Verifies an $O(\log N)$ inclusion proof against a pinned vault Merkle root.
pub fn verify_inclusion(
    merkle_key: &DerivedKey,
    expected_root: &[u8; DIGEST_LEN],
    leaf: &[u8; DIGEST_LEN],
    proof: &MerkleProof,
) -> bool {
    let key = merkle_key.as_bytes();
    let mut current = *leaf;
    for step in &proof.steps {
        current = if step.sibling_on_right {
            hash_pair(key, &current, &step.sibling)
        } else {
            hash_pair(key, &step.sibling, &current)
        };
    }
    ct_eq(&current, expected_root)
}

#[inline]
fn hash_pair(
    key: &[u8; DIGEST_LEN],
    left: &[u8; DIGEST_LEN],
    right: &[u8; DIGEST_LEN],
) -> [u8; DIGEST_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"otter:merkle-node:");
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}
