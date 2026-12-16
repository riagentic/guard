//! The record: one line per action, hash-chained.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordEntry {
    pub seq: u64,
    pub at: i64,
    pub action: String,
    pub decision: String,
    pub rule: String,
    pub result: String,
    #[serde(default)]
    pub snapshot: String,
    pub prev: String,
    pub hash: String,
}

/// Hash one record line into the chain. Fields are length-prefixed so no
/// choice of text can make two different lines hash the same.
#[allow(clippy::too_many_arguments)]
pub fn seal(
    prev: &str,
    seq: u64,
    at: i64,
    action: &str,
    decision: &str,
    rule: &str,
    result: &str,
    snapshot: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"guard-record-v2\0");
    hash_field(&mut h, prev.as_bytes());
    h.update(seq.to_be_bytes());
    h.update(at.to_be_bytes());
    hash_field(&mut h, action.as_bytes());
    hash_field(&mut h, decision.as_bytes());
    hash_field(&mut h, rule.as_bytes());
    hash_field(&mut h, result.as_bytes());
    hash_field(&mut h, snapshot.as_bytes());
    hex(&h.finalize())
}

/// Step 1/2 records had no snapshot id; verification still accepts them.
fn seal_v1(
    prev: &str,
    seq: u64,
    at: i64,
    action: &str,
    decision: &str,
    rule: &str,
    result: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"guard-record-v1\0");
    hash_field(&mut h, prev.as_bytes());
    h.update(seq.to_be_bytes());
    h.update(at.to_be_bytes());
    hash_field(&mut h, action.as_bytes());
    hash_field(&mut h, decision.as_bytes());
    hash_field(&mut h, rule.as_bytes());
    hash_field(&mut h, result.as_bytes());
    hex(&h.finalize())
}

fn hash_field(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Build the next entry from the current log.
pub fn next_entry(
    entries: &[RecordEntry],
    at: i64,
    action: &str,
    decision: &str,
    rule: &str,
    result: &str,
    snapshot: &str,
) -> RecordEntry {
    let prev = entries
        .last()
        .map(|e| e.hash.clone())
        .unwrap_or_else(|| GENESIS.into());
    let seq = entries.len() as u64 + 1;
    let hash = seal(&prev, seq, at, action, decision, rule, result, snapshot);
    RecordEntry {
        seq,
        at,
        action: action.into(),
        decision: decision.into(),
        rule: rule.into(),
        result: result.into(),
        snapshot: snapshot.into(),
        prev,
        hash,
    }
}

/// Check order, sequence numbers, previous hashes and every hash.
pub fn verify(entries: &[RecordEntry]) -> Result<(), String> {
    let mut prev = GENESIS.to_string();
    for (i, e) in entries.iter().enumerate() {
        let want_seq = i as u64 + 1;
        if e.seq != want_seq {
            return Err(format!("entry {want_seq}: seq is {}", e.seq));
        }
        if e.prev != prev {
            return Err(format!("entry {want_seq}: prev hash does not match"));
        }
        let want = seal(
            &prev,
            e.seq,
            e.at,
            &e.action,
            &e.decision,
            &e.rule,
            &e.result,
            &e.snapshot,
        );
        let legacy = e.snapshot.is_empty()
            && e.hash
                == seal_v1(
                    &prev,
                    e.seq,
                    e.at,
                    &e.action,
                    &e.decision,
                    &e.rule,
                    &e.result,
                );
        if e.hash != want && !legacy {
            return Err(format!("entry {want_seq}: hash does not match"));
        }
        prev = e.hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_builds_and_detects_tampering_and_truncation() {
        let mut v = vec![next_entry(
            &[],
            1,
            "start",
            "allow",
            "guard:run",
            "agent=claude",
            "",
        )];
        v.push(next_entry(
            &v,
            2,
            "connect",
            "block",
            "default:block",
            "evil.example",
            "",
        ));
        v.push(next_entry(
            &v,
            3,
            "finish",
            "exit=0",
            "",
            "M a.txt",
            "20261216T131500123Z-1",
        ));
        assert!(verify(&v).is_ok());
        let mut tampered = v.clone();
        tampered[1].result = "good.example".into();
        assert!(verify(&tampered).is_err());
        let mut deleted = v.clone();
        deleted.remove(1);
        assert!(verify(&deleted).is_err());
        // truncation is detected by the caller comparing the saved head.
        assert_ne!(v[2].hash, v[1].hash);
        assert_eq!(v[2].snapshot, "20261216T131500123Z-1");
    }

    #[test]
    fn legacy_v1_entries_still_verify() {
        let prev = GENESIS.to_string();
        let hash = seal_v1(&prev, 1, 5, "start", "allow", "guard:run", "agent=claude");
        let entry = RecordEntry {
            seq: 1,
            at: 5,
            action: "start".into(),
            decision: "allow".into(),
            rule: "guard:run".into(),
            result: "agent=claude".into(),
            snapshot: String::new(),
            prev,
            hash,
        };
        assert!(verify(&[entry]).is_ok());
    }
}
