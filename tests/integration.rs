//! Integration tests covering the 6-stage V2V ZKP pipeline:
//!   Stage 1 (Audit Ledger) -> Stage 2 (Consumer) -> Stage 3 (Provider) -> Stage 4 (Profit)
//!   -> Groth16 Preference Ordering -> Stage 5 (Linked Sufficiency)
//!   -> Stage 6 (ZkpSum Round Settlement + Hash Chain + Merkle Inclusion Proofs).

use std::path::Path;

use zkp_v2v::group::PedersenCommitment;
use zkp_v2v::ledger::{verify_merkle_proof, AuditLedger};
use zkp_v2v::privacy::{
    consumer_commit_with_witness, parse_cm, prove_profit_above_margin_at_pl,
    prove_round_settlement, prove_sufficient_energy_linked, provider_commit_with_witness,
    verify_consumer_commitment, verify_profit_with_margin, verify_provider_commitment_with_floor,
    verify_round_settlement, verify_sufficiency_linked,
};
use zkp_v2v::snark::{PreferenceCandidate, SnarkProver};

#[test]
fn test_end_to_end_consumer_flow() {
    let pc = PedersenCommitment::new();
    let ledger = AuditLedger::new(":memory:").expect("open ledger");

    let (pkg, _wit) = consumer_commit_with_witness(&pc, 1, 30.0, 15.0, 75.0).expect("commit");
    let json = serde_json::to_string(&pkg).expect("serialize");

    let pkg2: zkp_v2v::privacy::ConsumerProofPackage =
        serde_json::from_str(&json).expect("deserialize");
    assert!(
        verify_consumer_commitment(&pc, &pkg2),
        "consumer proof must verify after JSON roundtrip"
    );

    let id = ledger
        .log_proof("consumer_1", "commit_consumer", &json)
        .expect("log");
    let entries = ledger.get_proofs_by_actor("consumer_1").expect("query");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "commit_consumer");
    assert!(ledger.verify_chain().expect("chain"));
    let mp = ledger.generate_merkle_proof(id).expect("merkle proof");
    assert!(verify_merkle_proof(&mp));
}

#[test]
fn test_end_to_end_provider_flow() {
    let pc = PedersenCommitment::new();
    let ledger = AuditLedger::new(":memory:").expect("open ledger");

    let (pkg, _wit) = provider_commit_with_witness(&pc, 10, 50.0, 15.0, 8.0).expect("commit");
    let json = serde_json::to_string(&pkg).expect("serialize");

    let pkg2: zkp_v2v::privacy::ProviderProofPackage =
        serde_json::from_str(&json).expect("deserialize");
    assert!(
        verify_provider_commitment_with_floor(&pc, &pkg2, 8.0),
        "provider proof must verify against grid floor 8.0"
    );
    assert!(
        !verify_provider_commitment_with_floor(&pc, &pkg2, 10.0),
        "provider proof committed to floor 8.0 must not pass stricter floor 10.0"
    );

    ledger
        .log_proof("provider_10", "commit_provider", &json)
        .expect("log");
    assert_eq!(
        ledger.get_proofs_by_actor("provider_10").expect("query").len(),
        1
    );
}

#[test]
fn test_end_to_end_full_six_stage_matching_flow() {
    let pc = PedersenCommitment::new();
    let snark = SnarkProver::new(Path::new("circuits/build")).expect("load Groth16 circuit");
    let ledger = AuditLedger::new(":memory:").expect("open ledger");

    // Stage 2: Two consumers commit locally (retaining private witnesses)
    let (cpkg1, cwit1) = consumer_commit_with_witness(&pc, 1, 30.0, 15.0, 75.0).expect("c1");
    let (cpkg2, cwit2) = consumer_commit_with_witness(&pc, 2, 20.0, 10.0, 60.0).expect("c2");
    assert!(verify_consumer_commitment(&pc, &cpkg1));
    assert!(verify_consumer_commitment(&pc, &cpkg2));

    // Stage 3: Provider commits locally against Po = 8.0
    let (ppkg, pwit) = provider_commit_with_witness(&pc, 10, 50.0, 15.0, 8.0).expect("p10");
    assert!(verify_provider_commitment_with_floor(&pc, &ppkg, 8.0));

    // Stage 4: Bound profit proof against ProfitMargin = 30.0
    let profit_pf =
        prove_profit_above_margin_at_pl(&pc, 10, 1, 5, 197.4, 30.0).expect("profit proof");
    assert!(verify_profit_with_margin(&pc, &profit_pf, 30.0));

    // Groth16 preference ordering: Provider 10 proves C1 (profit 19740) >= C2 (profit 13160)
    let pref_pf = snark
        .prove_preference_order(
            1,
            5,
            "provider",
            10,
            false,
            &[
                PreferenceCandidate::new(1, 19_740),
                PreferenceCandidate::new(2, 13_160),
            ],
        )
        .expect("pref proof");
    assert!(snark.verify_preference_order(&pref_pf).expect("verify pref"));

    // Stage 5: Cross-stage homomorphically linked sufficiency proof (P10 -> C1)
    let cm_avail = parse_cm(&ppkg.cm_avail).unwrap();
    let cm_req1 = parse_cm(&cpkg1.cm_req).unwrap();
    let cm_req2 = parse_cm(&cpkg2.cm_req).unwrap();
    let suff_pf = prove_sufficient_energy_linked(
        &pc,
        10,
        1,
        50.0,
        &pwit.r_avail_biguint().unwrap(),
        30.0,
        &cwit1.r_req_biguint().unwrap(),
    )
    .expect("linked sufficiency");
    assert!(verify_sufficiency_linked(&pc, &suff_pf, &cm_avail, &cm_req1));
    assert!(
        !verify_sufficiency_linked(&pc, &suff_pf, &cm_avail, &cm_req2),
        "linked proof for C1 must fail against C2's commitment"
    );

    // Stage 6: Round settlement ZkpSum over Stage 2 consumer commitments
    let settlement = prove_round_settlement(
        &pc,
        1,
        vec![1, 2],
        vec![10, 11],
        &[cwit1.req_wh, cwit2.req_wh],
        &[cwit1.r_req_biguint().unwrap(), cwit2.r_req_biguint().unwrap()],
    )
    .expect("settlement");
    assert_eq!(settlement.total_energy_wh, 50_000);
    assert!(verify_round_settlement(
        &pc,
        &settlement,
        &[cm_req1, cm_req2]
    ));

    // Log every stage to the tamper-evident hash-chained + Merkle audit ledger
    let id1 = ledger
        .log_proof("consumer_1", "commit_consumer", &serde_json::to_string(&cpkg1).unwrap())
        .unwrap();
    ledger
        .log_proof("provider_10", "commit_provider", &serde_json::to_string(&ppkg).unwrap())
        .unwrap();
    ledger
        .log_proof("provider_10", "prove_profit", &serde_json::to_string(&profit_pf).unwrap())
        .unwrap();
    ledger
        .log_proof("provider_10", "prove_preference_order", &serde_json::to_string(&pref_pf).unwrap())
        .unwrap();
    ledger
        .log_proof("provider_10", "prove_sufficiency_linked", &serde_json::to_string(&suff_pf).unwrap())
        .unwrap();
    let id_last = ledger
        .log_proof("coordinator", "prove_round_settlement", &serde_json::to_string(&settlement).unwrap())
        .unwrap();

    assert_eq!(ledger.get_all_proofs().unwrap().len(), 6);
    assert!(ledger.verify_chain().unwrap());

    let root = ledger.compute_merkle_root().unwrap();
    let mp1 = ledger.generate_merkle_proof(id1).unwrap();
    let mp_last = ledger.generate_merkle_proof(id_last).unwrap();
    assert_eq!(mp1.root_hash, root);
    assert_eq!(mp_last.root_hash, root);
    assert!(verify_merkle_proof(&mp1));
    assert!(verify_merkle_proof(&mp_last));
}
