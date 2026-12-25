// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Additive Evergreen `:lang-epoch` auto-upgrade pass (Epoch 1 -> Epoch 2+).
//!
//! Upgrades `TopNode::lang_epoch` monotonically without touching `hash.rs` or `parser.rs`
//! (Epoch 1 wire format and `policy_hash` remain unchanged).
//!
//! # Hash semantics
//!
//! In `hash.rs`, [`compute_node_hashes`] **does** include `lang_epoch` under key `"e"`
//! in the `0xA1` contract CBOR map for all four [`TopNode`] variants (`Fn`, `ExternCpp`,
//! `Struct`, `Enum`). Consequently:
//! - When `from_epoch < target_epoch`, `contract_hash_after` differs from
//!   `contract_hash_before` and both digests are reported honestly in [`UpgradeReceipt`].
//! - `oracle_hash` (`0xA2`), `body_hash` (`0xA3`), and `policy_hash` (`0xA4`) do **not**
//!   include `lang_epoch` and are strictly verified to remain unchanged.
//! - When `from_epoch == target_epoch`, the upgrade is an idempotent no-op with empty
//!   `rules_applied` and identical hashes across all four domains.

use serde::{Deserialize, Serialize};

use crate::{compute_node_hashes, TopNode};

/// Verifiable audit receipt emitted for each node processed by [`auto_upgrade_node`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeReceipt {
    pub node_id: String,
    pub from_epoch: u32,
    pub to_epoch: u32,
    pub contract_hash_before: String,
    pub contract_hash_after: String,
    pub oracle_hash_before: String,
    pub oracle_hash_after: String,
    pub rules_applied: Vec<String>,
}

fn node_epoch(node: &TopNode) -> u32 {
    match node {
        TopNode::Fn(f) => f.lang_epoch,
        TopNode::ExternCpp(e) => e.lang_epoch,
        TopNode::Struct(s) => s.lang_epoch,
        TopNode::Enum(e) => e.lang_epoch,
    }
}

fn set_node_epoch(node: &mut TopNode, epoch: u32) {
    match node {
        TopNode::Fn(f) => f.lang_epoch = epoch,
        TopNode::ExternCpp(e) => e.lang_epoch = epoch,
        TopNode::Struct(s) => s.lang_epoch = epoch,
        TopNode::Enum(e) => e.lang_epoch = epoch,
    }
}

/// Upgrade a single [`TopNode`] monotonically to `target_epoch`.
///
/// - Returns `Err` if `target_epoch == 0`.
/// - Returns `Err` if `target_epoch < current_epoch` (downgrades are forbidden).
/// - Is idempotent when `target_epoch == current_epoch` (`rules_applied` is empty).
/// - On `from_epoch < target_epoch`, sets `lang_epoch = target_epoch` and records
///   `"epoch_bump"` in [`UpgradeReceipt::rules_applied`].
///
/// Because [`compute_node_hashes`] hashes `lang_epoch` (key `"e"`) into `contract_hash`
/// (`0xA1`), `contract_hash_after` will differ from `contract_hash_before` after an epoch
/// bump; both values are recorded accurately in the returned receipt. `oracle_hash`
/// (`0xA2`), `body_hash` (`0xA3`), and `policy_hash` (`0xA4`) are strictly verified to
/// remain identical.
pub fn auto_upgrade_node(
    node: &TopNode,
    target_epoch: u32,
) -> Result<(TopNode, UpgradeReceipt), &'static str> {
    if target_epoch == 0 {
        return Err("target_epoch must be >= 1");
    }

    let from_epoch = node_epoch(node);
    if target_epoch < from_epoch {
        return Err("epoch downgrade is not permitted");
    }

    let hashes_before = compute_node_hashes(node);
    let mut upgraded = node.clone();
    let mut rules_applied = Vec::new();

    if target_epoch > from_epoch {
        set_node_epoch(&mut upgraded, target_epoch);
        rules_applied.push("epoch_bump".to_string());
    }

    let hashes_after = compute_node_hashes(&upgraded);

    if hashes_after.oracle_hash != hashes_before.oracle_hash {
        return Err("oracle_hash changed during epoch upgrade");
    }
    if hashes_after.body_hash != hashes_before.body_hash {
        return Err("body_hash changed during epoch upgrade");
    }
    if hashes_after.policy_hash != hashes_before.policy_hash {
        return Err("policy_hash changed during epoch upgrade");
    }
    if target_epoch == from_epoch && hashes_after.contract_hash != hashes_before.contract_hash {
        return Err("contract_hash changed during idempotent no-op upgrade");
    }

    let receipt = UpgradeReceipt {
        node_id: upgraded.id().to_string(),
        from_epoch,
        to_epoch: target_epoch,
        contract_hash_before: hashes_before.contract_hash,
        contract_hash_after: hashes_after.contract_hash,
        oracle_hash_before: hashes_before.oracle_hash,
        oracle_hash_after: hashes_after.oracle_hash,
        rules_applied,
    };

    Ok((upgraded, receipt))
}

/// Upgrade every node in a module slice monotonically to `target_epoch`.
///
/// Rejects `target_epoch == 0` even when `nodes` is empty, and fails fast if any node
/// would require a downgrade or violates hash-preservation invariants.
pub fn auto_upgrade_module(
    nodes: &[TopNode],
    target_epoch: u32,
) -> Result<(Vec<TopNode>, Vec<UpgradeReceipt>), &'static str> {
    if target_epoch == 0 {
        return Err("target_epoch must be >= 1");
    }

    let mut upgraded_nodes = Vec::with_capacity(nodes.len());
    let mut receipts = Vec::with_capacity(nodes.len());
    for node in nodes {
        let (upgraded, receipt) = auto_upgrade_node(node, target_epoch)?;
        upgraded_nodes.push(upgraded);
        receipts.push(receipt);
    }

    Ok((upgraded_nodes, receipts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{format_aion_module, parse_aion_module};

    const EPOCH1_MODULE: &str = "\
@epoch(1)
@intent(\"Add one\")
@provenance(human,1,aion.test)
@effects(pure)
@fp(strict)
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}
fn up.add_one(x:i32)->out:i32{
  alu::add<i32>(x,i32(1))[overflow=trap]
}

@epoch(1)
@intent(\"Write UTF-8 byte slice to stdout via C ABI\")
@provenance(architect,1,aion.init)
@effects(ffi.external)
extern \"AionAbiV1\" lib(aion_std_io,\"^1.0.0\") sym(\"aion_write_stdout\") trampoline(noexcept_catch_status) fn io.write_stdout(msg:Slice<u8>)->rc:i32;

@epoch(1)
@intent(\"2D point\")
@provenance(human,1,aion.test)
@effects(pure)
struct up.Pt align(8){
  x:f32,
  y:f32,
}

@epoch(1)
@intent(\"State machine\")
@provenance(human,1,aion.test)
@effects(pure)
enum up.State:u8{
  Idle=0,
  Running(u32)=1,
}
";

    #[test]
    fn upgrade_epoch_1_to_2_all_variants() {
        let nodes = parse_aion_module(EPOCH1_MODULE).expect("epoch 1 module parses");
        assert_eq!(nodes.len(), 4);

        let (upgraded, receipts) =
            auto_upgrade_module(&nodes, 2).expect("epoch 1 -> 2 upgrade succeeds");
        assert_eq!(upgraded.len(), 4);
        assert_eq!(receipts.len(), 4);

        for ((before, after), receipt) in nodes.iter().zip(upgraded.iter()).zip(receipts.iter()) {
            let hb = compute_node_hashes(before);
            let ha = compute_node_hashes(after);

            assert_eq!(node_epoch(before), 1);
            assert_eq!(node_epoch(after), 2);
            assert_eq!(receipt.node_id, before.id());
            assert_eq!(receipt.from_epoch, 1);
            assert_eq!(receipt.to_epoch, 2);
            assert_eq!(receipt.rules_applied, vec!["epoch_bump".to_string()]);

            // `compute_node_hashes` includes `lang_epoch` ("e") in contract_hash (0xA1),
            // so the receipt must honestly record the updated contract hash.
            assert_eq!(receipt.contract_hash_before, hb.contract_hash);
            assert_eq!(receipt.contract_hash_after, ha.contract_hash);
            assert_ne!(receipt.contract_hash_before, receipt.contract_hash_after);

            // `oracle_hash` (0xA2), `body_hash` (0xA3), and `policy_hash` (0xA4) stay invariant.
            assert_eq!(receipt.oracle_hash_before, hb.oracle_hash);
            assert_eq!(receipt.oracle_hash_after, ha.oracle_hash);
            assert_eq!(receipt.oracle_hash_before, receipt.oracle_hash_after);
            assert_eq!(hb.body_hash, ha.body_hash);
            assert_eq!(hb.policy_hash, ha.policy_hash);

            // Receipt JSON serde round-trip.
            let json = serde_json::to_string(receipt).expect("receipt serializes");
            let decoded: UpgradeReceipt =
                serde_json::from_str(&json).expect("receipt deserializes");
            assert_eq!(&decoded, receipt);
        }
    }

    #[test]
    fn upgrade_epoch_2_to_2_is_idempotent_noop() {
        let nodes = parse_aion_module(EPOCH1_MODULE).expect("epoch 1 module parses");
        let (epoch2, _) = auto_upgrade_module(&nodes, 2).expect("epoch 1 -> 2 succeeds");

        let (again, receipts) =
            auto_upgrade_module(&epoch2, 2).expect("epoch 2 -> 2 no-op succeeds");
        assert_eq!(again, epoch2);
        assert_eq!(receipts.len(), epoch2.len());

        for receipt in &receipts {
            assert_eq!(receipt.from_epoch, 2);
            assert_eq!(receipt.to_epoch, 2);
            assert!(receipt.rules_applied.is_empty());
            assert_eq!(receipt.contract_hash_before, receipt.contract_hash_after);
            assert_eq!(receipt.oracle_hash_before, receipt.oracle_hash_after);
        }
    }

    #[test]
    fn rejects_downgrade_2_to_1() {
        let nodes = parse_aion_module(EPOCH1_MODULE).expect("epoch 1 module parses");
        let (epoch2, _) = auto_upgrade_module(&nodes, 2).expect("epoch 1 -> 2 succeeds");

        for node in &epoch2 {
            assert!(auto_upgrade_node(node, 1).is_err());
        }
        assert!(auto_upgrade_module(&epoch2, 1).is_err());
    }

    #[test]
    fn rejects_target_epoch_zero() {
        let nodes = parse_aion_module(EPOCH1_MODULE).expect("epoch 1 module parses");

        for node in &nodes {
            assert!(auto_upgrade_node(node, 0).is_err());
        }
        assert!(auto_upgrade_module(&nodes, 0).is_err());
        assert!(auto_upgrade_module(&[], 0).is_err());
    }

    #[test]
    fn upgraded_module_roundtrips_through_format_and_parse() {
        let nodes = parse_aion_module(EPOCH1_MODULE).expect("epoch 1 module parses");
        let (upgraded, _) = auto_upgrade_module(&nodes, 2).expect("epoch 1 -> 2 succeeds");

        let formatted = format_aion_module(&upgraded);
        let expected = EPOCH1_MODULE.replace("@epoch(1)", "@epoch(2)");
        assert_eq!(formatted, expected);
        assert!(!formatted.contains("@epoch(1)"));
        assert_eq!(formatted.matches("@epoch(2)").count(), 4);

        let reparsed = parse_aion_module(&formatted).expect("formatted epoch 2 module reparses");
        assert_eq!(reparsed, upgraded);
        assert_eq!(format_aion_module(&reparsed), formatted);
    }

    #[test]
    fn mixed_epoch_module_upgrades_only_stale_nodes() {
        let nodes = parse_aion_module(EPOCH1_MODULE).expect("epoch 1 module parses");
        let (first_v2, _) = auto_upgrade_node(&nodes[0], 2).expect("single node upgrade succeeds");
        let mixed = vec![first_v2, nodes[1].clone()];

        let (upgraded, receipts) =
            auto_upgrade_module(&mixed, 2).expect("mixed module upgrade succeeds");
        assert_eq!(upgraded.len(), 2);
        assert_eq!(node_epoch(&upgraded[0]), 2);
        assert_eq!(node_epoch(&upgraded[1]), 2);

        assert_eq!(receipts[0].from_epoch, 2);
        assert_eq!(receipts[0].to_epoch, 2);
        assert!(receipts[0].rules_applied.is_empty());
        assert_eq!(
            receipts[0].contract_hash_before,
            receipts[0].contract_hash_after
        );

        assert_eq!(receipts[1].from_epoch, 1);
        assert_eq!(receipts[1].to_epoch, 2);
        assert_eq!(receipts[1].rules_applied, vec!["epoch_bump".to_string()]);
        assert_ne!(
            receipts[1].contract_hash_before,
            receipts[1].contract_hash_after
        );
    }
}
