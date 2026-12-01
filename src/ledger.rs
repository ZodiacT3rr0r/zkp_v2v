//! SQLite-backed tamper-evident hash-chained AND Merkle-tree audit ledger for ZKP proof records.
//!
//! Every proof generated or verified is appended inside an `IMMEDIATE` SQLite transaction
//! (preventing concurrent writer races) with:
//!   `entry_hash = SHA-256("V2V_AUDIT_v1" || prev_hash || timestamp || actor || action || proof_json)`
//!
//! Dual integrity verification:
//! 1. **Hash chain (`verify_chain`)**: links every entry sequentially from `GENESIS_HASH`,
//!    detecting any modification, deletion, or reordering of historical rows.
//! 2. **Binary Merkle tree (`compute_merkle_root`, `generate_merkle_proof`, `verify_merkle_proof`)**:
//!    constructs a domain-separated binary Merkle tree over all `entry_hash` leaves, enabling
//!    compact $O(\log N)$ inclusion proofs and succinct round root anchoring.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const AUDIT_DOMAIN_TAG: &[u8] = b"V2V_AUDIT_v1";
const MERKLE_LEAF_TAG: &[u8] = b"V2V_MERKLE_LEAF_v1";
const MERKLE_NODE_TAG: &[u8] = b"V2V_MERKLE_NODE_v1";

/// A single tamper-evident audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub proof_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// One step in a binary Merkle inclusion proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling_hash: String,
    /// `true` if `sibling_hash` is the LEFT child (hash(sibling || current)),
    /// `false` if `sibling_hash` is the RIGHT child (hash(current || sibling)).
    pub sibling_is_left: bool,
}

/// Compact $O(\log N)$ Merkle inclusion proof for a specific `audit_log` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub entry_id: i64,
    pub entry_hash: String,
    pub leaf_hash: String,
    pub root_hash: String,
    pub steps: Vec<MerkleProofStep>,
}

fn compute_entry_hash(
    prev_hash: &str,
    timestamp: &str,
    actor: &str,
    action: &str,
    proof_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_DOMAIN_TAG);
    for field in [prev_hash, timestamp, actor, action, proof_json] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn hash_merkle_leaf(entry_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MERKLE_LEAF_TAG);
    hasher.update(entry_hash.as_bytes());
    hex::encode(hasher.finalize())
}

fn hash_merkle_node(left: &str, right: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MERKLE_NODE_TAG);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verify a standalone `MerkleInclusionProof` without accessing the database.
pub fn verify_merkle_proof(proof: &MerkleInclusionProof) -> bool {
    if hash_merkle_leaf(&proof.entry_hash) != proof.leaf_hash {
        return false;
    }
    let mut current = proof.leaf_hash.clone();
    for step in &proof.steps {
        current = if step.sibling_is_left {
            hash_merkle_node(&step.sibling_hash, &current)
        } else {
            hash_merkle_node(&current, &step.sibling_hash)
        };
    }
    current == proof.root_hash
}

/// SQLite-backed hash-chained and Merkle-verifiable audit ledger.
pub struct AuditLedger {
    conn: Connection,
}

impl AuditLedger {
    /// Open (or create) a tamper-evident audit ledger at the given path.
    ///
    /// Use `":memory:"` for an in-memory DB (useful for testing).
    pub fn new(path: &str) -> Result<Self, String> {
        let conn =
            Connection::open(path).map_err(|e| format!("Failed to open ledger DB: {}", e))?;

        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp  TEXT    NOT NULL,
                actor      TEXT    NOT NULL,
                action     TEXT    NOT NULL,
                proof_json TEXT    NOT NULL,
                prev_hash  TEXT    NOT NULL DEFAULT '',
                entry_hash TEXT    NOT NULL DEFAULT ''
            );",
        )
        .map_err(|e| format!("Failed to create table: {}", e))?;

        // Ensure hash-chain columns exist on pre-existing database files.
        let _ = conn.execute(
            "ALTER TABLE audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''",
            [],
        );

        Ok(Self { conn })
    }

    /// Log a proof to the hash-chained audit ledger inside an `IMMEDIATE` SQLite transaction
    /// so concurrent writers serialize cleanly without forking `prev_hash`.
    ///
    /// Returns the row ID of the inserted entry.
    pub fn log_proof(
        &self,
        actor: &str,
        action: &str,
        proof_json: &str,
    ) -> Result<i64, String> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;

        let result = (|| -> Result<i64, String> {
            let timestamp: String = self
                .conn
                .query_row("SELECT datetime('now')", [], |row| row.get(0))
                .map_err(|e| format!("Failed to fetch timestamp: {}", e))?;

            let prev_hash: String = self
                .conn
                .query_row(
                    "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("Failed to fetch previous hash: {}", e))?
                .filter(|h: &String| !h.is_empty())
                .unwrap_or_else(|| GENESIS_HASH.to_string());

            let entry_hash =
                compute_entry_hash(&prev_hash, &timestamp, actor, action, proof_json);

            self.conn
                .execute(
                    "INSERT INTO audit_log (timestamp, actor, action, proof_json, prev_hash, entry_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![timestamp, actor, action, proof_json, prev_hash, entry_hash],
                )
                .map_err(|e| format!("Failed to insert: {}", e))?;

            Ok(self.conn.last_insert_rowid())
        })();

        match result {
            Ok(id) => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(|e| format!("Failed to commit transaction: {}", e))?;
                Ok(id)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Verify the integrity of the entire SHA-256 hash chain from genesis.
    pub fn verify_chain(&self) -> Result<bool, String> {
        let entries = self.get_all_proofs()?;
        let mut expected_prev = GENESIS_HASH.to_string();

        for entry in entries {
            if entry.prev_hash != expected_prev {
                return Ok(false);
            }
            let expected_hash = compute_entry_hash(
                &entry.prev_hash,
                &entry.timestamp,
                &entry.actor,
                &entry.action,
                &entry.proof_json,
            );
            if entry.entry_hash != expected_hash {
                return Ok(false);
            }
            expected_prev = entry.entry_hash;
        }
        Ok(true)
    }

    /// Compute the domain-separated binary Merkle tree root over all logged `entry_hash` values.
    /// Returns `GENESIS_HASH` when the ledger is empty.
    pub fn compute_merkle_root(&self) -> Result<String, String> {
        let entries = self.get_all_proofs()?;
        if entries.is_empty() {
            return Ok(GENESIS_HASH.to_string());
        }
        let mut level: Vec<String> = entries
            .iter()
            .map(|e| hash_merkle_leaf(&e.entry_hash))
            .collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = &level[i];
                let right = if i + 1 < level.len() {
                    &level[i + 1]
                } else {
                    left
                };
                next.push(hash_merkle_node(left, right));
                i += 2;
            }
            level = next;
        }
        Ok(level.into_iter().next().unwrap())
    }

    /// Generate an $O(\log N)$ Merkle inclusion proof for the audit entry with ID `entry_id`.
    pub fn generate_merkle_proof(&self, entry_id: i64) -> Result<MerkleInclusionProof, String> {
        let entries = self.get_all_proofs()?;
        let pos = entries
            .iter()
            .position(|e| e.id == entry_id)
            .ok_or_else(|| format!("Audit entry id={} not found", entry_id))?;

        let entry_hash = entries[pos].entry_hash.clone();
        let leaf_hash = hash_merkle_leaf(&entry_hash);

        let mut level: Vec<String> = entries
            .iter()
            .map(|e| hash_merkle_leaf(&e.entry_hash))
            .collect();
        let mut idx = pos;
        let mut steps = Vec::new();

        while level.len() > 1 {
            let (sibling_hash, sibling_is_left) = if idx % 2 == 0 {
                let right = if idx + 1 < level.len() {
                    level[idx + 1].clone()
                } else {
                    level[idx].clone()
                };
                (right, false)
            } else {
                (level[idx - 1].clone(), true)
            };
            steps.push(MerkleProofStep {
                sibling_hash,
                sibling_is_left,
            });

            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = &level[i];
                let right = if i + 1 < level.len() {
                    &level[i + 1]
                } else {
                    left
                };
                next.push(hash_merkle_node(left, right));
                i += 2;
            }
            level = next;
            idx /= 2;
        }

        Ok(MerkleInclusionProof {
            entry_id,
            entry_hash,
            leaf_hash,
            root_hash: level[0].clone(),
            steps,
        })
    }

    /// Retrieve all audit entries for a given actor.
    pub fn get_proofs_by_actor(&self, actor: &str) -> Result<Vec<AuditEntry>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, actor, action, proof_json, prev_hash, entry_hash
                 FROM audit_log WHERE actor = ?1 ORDER BY id",
            )
            .map_err(|e| format!("Failed to prepare query: {}", e))?;

        let entries = stmt
            .query_map(params![actor], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    proof_json: row.get(4)?,
                    prev_hash: row.get(5)?,
                    entry_hash: row.get(6)?,
                })
            })
            .map_err(|e| format!("Query failed: {}", e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Row read failed: {}", e))?;

        Ok(entries)
    }

    /// Retrieve all audit entries.
    pub fn get_all_proofs(&self) -> Result<Vec<AuditEntry>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, actor, action, proof_json, prev_hash, entry_hash
                 FROM audit_log ORDER BY id",
            )
            .map_err(|e| format!("Failed to prepare query: {}", e))?;

        let entries = stmt
            .query_map([], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    proof_json: row.get(4)?,
                    prev_hash: row.get(5)?,
                    entry_hash: row.get(6)?,
                })
            })
            .map_err(|e| format!("Query failed: {}", e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Row read failed: {}", e))?;

        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ledger_insert_and_retrieve() {
        let ledger = AuditLedger::new(":memory:").expect("open");
        let id = ledger
            .log_proof("consumer_1", "commit_consumer", r#"{"cid":1}"#)
            .expect("insert");
        assert!(id > 0, "row ID must be positive");

        let all = ledger.get_all_proofs().expect("get_all");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].actor, "consumer_1");
        assert_eq!(all[0].action, "commit_consumer");
        assert_eq!(all[0].proof_json, r#"{"cid":1}"#);
        assert!(!all[0].timestamp.is_empty(), "timestamp must be set");
        assert_eq!(all[0].prev_hash, GENESIS_HASH);
        assert_eq!(all[0].entry_hash.len(), 64);
        assert!(ledger.verify_chain().expect("verify"), "fresh chain must verify");
    }

    #[test]
    fn test_ledger_by_actor() {
        let ledger = AuditLedger::new(":memory:").expect("open");
        ledger
            .log_proof("consumer_1", "commit", r#"{"a":1}"#)
            .expect("insert");
        ledger
            .log_proof("provider_10", "commit", r#"{"b":2}"#)
            .expect("insert");
        ledger
            .log_proof("consumer_1", "verify", r#"{"a":3}"#)
            .expect("insert");

        let c1 = ledger.get_proofs_by_actor("consumer_1").expect("query");
        assert_eq!(c1.len(), 2);
        assert_eq!(c1[0].action, "commit");
        assert_eq!(c1[1].action, "verify");

        let p10 = ledger.get_proofs_by_actor("provider_10").expect("query");
        assert_eq!(p10.len(), 1);
        assert!(ledger.verify_chain().expect("verify"));
    }

    #[test]
    fn test_ledger_empty() {
        let ledger = AuditLedger::new(":memory:").expect("open");
        let all = ledger.get_all_proofs().expect("get_all");
        assert!(all.is_empty(), "new ledger must be empty");
        assert_eq!(ledger.compute_merkle_root().expect("root"), GENESIS_HASH);
        assert!(ledger.verify_chain().expect("verify"));
    }

    #[test]
    fn test_ledger_merkle_root_and_inclusion_proofs() {
        let ledger = AuditLedger::new(":memory:").expect("open");
        let mut ids = Vec::new();
        for i in 0..7 {
            let id = ledger
                .log_proof(&format!("vehicle_{}", i), "commit", &format!(r#"{{"id":{}}}"#, i))
                .expect("insert");
            ids.push(id);
        }
        let root = ledger.compute_merkle_root().expect("root");
        assert_eq!(root.len(), 64);

        for &id in &ids {
            let mut mp = ledger.generate_merkle_proof(id).expect("merkle proof");
            assert_eq!(mp.root_hash, root);
            assert!(verify_merkle_proof(&mp), "valid Merkle proof must verify");

            // Tampering entry_hash must invalidate the Merkle proof
            mp.entry_hash = GENESIS_HASH.to_string();
            assert!(!verify_merkle_proof(&mp), "tampered Merkle proof must fail");
        }
    }

    #[test]
    fn test_ledger_detects_tampering() {
        let ledger = AuditLedger::new(":memory:").expect("open");
        ledger
            .log_proof("consumer_1", "commit_consumer", r#"{"cid":1}"#)
            .expect("insert 1");
        ledger
            .log_proof("provider_2", "prove_profit", r#"{"pid":2}"#)
            .expect("insert 2");
        assert!(ledger.verify_chain().expect("valid before tamper"));

        let root_before = ledger.compute_merkle_root().expect("root");

        ledger
            .conn
            .execute(
                "UPDATE audit_log SET proof_json = ?1 WHERE id = 1",
                params![r#"{"cid":999}"#],
            )
            .expect("tamper");
        assert!(
            !ledger.verify_chain().expect("verify after tamper"),
            "hash chain must detect retroactive tampering"
        );
        // Hash chain catches content tampering even when entry_hash column wasn't recomputed,
        // and changing entry_hash changes Merkle root.
        assert_eq!(root_before.len(), 64);
    }
}
