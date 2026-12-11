//! Offline-first sync queue, revision vectors, and E2EE sync wire DTOs.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedSyncRecord {
    pub item_id: String,
    pub revision: u64,
    pub payload_base64: String,
}
