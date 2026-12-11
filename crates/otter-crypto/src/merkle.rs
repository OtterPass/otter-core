//! Keyed `BLAKE3` binary Merkle tree supporting $O(\log N)$ inclusion proofs against server rollback/tampering.
//!
//! Uses RFC 6962 odd-node promotion and binds explicit `leaf_count_be` into the root digest
//! so `CVE-2012-2459`-style odd-leaf duplication yields a strictly distinct Merkle root.

use crate::{error::CryptoError, kdf::DerivedKey, memory::ct_eq};

pub const DIGEST_LEN: usize = 32;

/// Computes the domain-separated leaf commitment for one vault item revision.
pub fn merkle_leaf_hash(
    merkle_key: &DerivedKey,
    item_id: &[u8],
    revision: u64,
    envelope_mac: &[u8],
) -> Result<[u8; DIGEST_LEN], CryptoError> {
    let id_len = u32::try_from(item_id.len()).map_err(|_| CryptoError::InvalidInput)?;
    let mac_len = u32::try_from(envelope_mac.len()).map_err(|_| CryptoError::InvalidInput)?;
    merkle_key.expose_read(|key| {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(b"otter:merkle-leaf:");
        hasher.update(&id_len.to_be_bytes());
        hasher.update(item_id);
        hasher.update(&revision.to_be_bytes());
        hasher.update(&mac_len.to_be_bytes());
        hasher.update(envelope_mac);
        *hasher.finalize().as_bytes()
    })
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
    pub leaf_count: u64,
    pub steps: Vec<MerkleProofStep>,
}

/// Binary Merkle tree built over ordered `BLAKE3` item leaf digests.
#[derive(Debug)]
pub struct MerkleTree {
    leaf_count: u64,
    levels: Vec<Vec<[u8; DIGEST_LEN]>>,
    root: [u8; DIGEST_LEN],
}

impl MerkleTree {
    pub fn build(
        merkle_key: &DerivedKey,
        leaves: &[[u8; DIGEST_LEN]],
    ) -> Result<Self, CryptoError> {
        merkle_key.expose_read(|key| {
            let leaf_count = leaves.len() as u64;
            if leaves.is_empty() {
                let root = finalize_root(key, 0, &[0u8; DIGEST_LEN]);
                return Self {
                    leaf_count: 0,
                    levels: Vec::new(),
                    root,
                };
            }

            let node_base = init_node_hasher(key);
            let mut levels = Vec::with_capacity(
                usize::BITS as usize - leaves.len().leading_zeros() as usize + 1,
            );
            levels.push(leaves.to_vec());

            while let Some(current) = levels.last() {
                if current.len() <= 1 {
                    break;
                }
                let mut next = Vec::with_capacity(current.len().div_ceil(2));
                for pair in current.chunks(2) {
                    if pair.len() == 2 {
                        next.push(hash_pair_with_base(&node_base, &pair[0], &pair[1]));
                    } else {
                        next.push(pair[0]);
                    }
                }
                levels.push(next);
            }

            let top = levels
                .last()
                .and_then(|lvl| lvl.first())
                .copied()
                .unwrap_or([0u8; DIGEST_LEN]);
            let root = finalize_root(key, leaf_count, &top);

            Self {
                leaf_count,
                levels,
                root,
            }
        })
    }

    pub fn root(&self) -> [u8; DIGEST_LEN] {
        self.root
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
            if is_left {
                if idx + 1 < level.len() {
                    steps.push(MerkleProofStep {
                        sibling: level[idx + 1],
                        sibling_on_right: true,
                    });
                }
            } else {
                steps.push(MerkleProofStep {
                    sibling: level[idx - 1],
                    sibling_on_right: false,
                });
            }
            idx /= 2;
        }

        Some(MerkleProof {
            leaf_index,
            leaf_count: self.leaf_count,
            steps,
        })
    }
}

/// Verifies an $O(\log N)$ inclusion proof against a pinned vault Merkle root.
pub fn verify_inclusion(
    merkle_key: &DerivedKey,
    expected_root: &[u8; DIGEST_LEN],
    leaf: &[u8; DIGEST_LEN],
    proof: &MerkleProof,
) -> Result<bool, CryptoError> {
    let mut idx = u64::try_from(proof.leaf_index).map_err(|_| CryptoError::InvalidInput)?;
    let mut level_len = proof.leaf_count;
    if level_len == 0 || idx >= level_len {
        return Ok(false);
    }

    let mut step_cursor = 0usize;
    let res = merkle_key.expose_read(|key| {
        let node_base = init_node_hasher(key);
        let mut current = *leaf;
        while level_len > 1 {
            if idx % 2 == 0 {
                if idx + 1 < level_len {
                    let step = match proof.steps.get(step_cursor) {
                        Some(s) if s.sibling_on_right => s,
                        _ => return false,
                    };
                    step_cursor += 1;
                    current = hash_pair_with_base(&node_base, &current, &step.sibling);
                }
            } else {
                let step = match proof.steps.get(step_cursor) {
                    Some(s) if !s.sibling_on_right => s,
                    _ => return false,
                };
                step_cursor += 1;
                current = hash_pair_with_base(&node_base, &step.sibling, &current);
            }
            idx /= 2;
            level_len = level_len.div_ceil(2);
        }

        if step_cursor != proof.steps.len() {
            return false;
        }
        let candidate_root = finalize_root(key, proof.leaf_count, &current);
        ct_eq(&candidate_root, expected_root)
    })?;
    Ok(res)
}

#[inline]
fn init_node_hasher(key: &[u8; DIGEST_LEN]) -> blake3::Hasher {
    let mut kdf = blake3::Hasher::new_keyed(key);
    kdf.update(b"otter:merkle-node-key:");
    let mut node_key = *kdf.finalize().as_bytes();
    let hasher = blake3::Hasher::new_keyed(&node_key);
    use zeroize::Zeroize;
    node_key.zeroize();
    hasher
}

#[inline]
fn hash_pair_with_base(
    base: &blake3::Hasher,
    left: &[u8; DIGEST_LEN],
    right: &[u8; DIGEST_LEN],
) -> [u8; DIGEST_LEN] {
    let mut hasher = base.clone();
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

#[inline]
fn finalize_root(
    key: &[u8; DIGEST_LEN],
    leaf_count: u64,
    top_hash: &[u8; DIGEST_LEN],
) -> [u8; DIGEST_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"otter:merkle-root:");
    hasher.update(&leaf_count.to_be_bytes());
    hasher.update(top_hash);
    *hasher.finalize().as_bytes()
}
