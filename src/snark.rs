//! zkSNARK committed comparison proofs via Groth16 over BN254.
//!
//! Proves that two privately committed 64-bit utilities satisfy `utility_a > utility_b`
//! (strict mode) or `utility_a >= utility_b` (non-strict mode, allowing ties) using the
//! Circom `CommittedUtilityComparison(64)` circuit compiled by `setup/trusted_setup.sh`.
//!
//! Cryptographic guarantees:
//! - Commitment binding: `cm_a == Poseidon(utility_a, salt_a)` and `cm_b == Poseidon(utility_b, salt_b)`
//!   are enforced inside the R1CS circuit and passed as Groth16 public inputs.
//! - Field wrap-around protection: `Num2Bits(64)` constrains both `utility_a` and `utility_b`
//!   strictly to `[0, 2^64 - 1]`.
//! - Anti-replay context binding: `context_id = SHA-256("V2V_CMP_CTX_v1" || round || pl || role
//!   || actor || cand_a || cand_b) mod r` is anchored in a quadratic R1CS constraint so a proof
//!   from one (round, PL, actor, candidate pair) cannot be replayed anywhere else.
//! - Preference list verification (`PreferenceListProof`): proves an entire Gale-Shapley
//!   preference ranking `[c_1, ..., c_m]` is honestly sorted using `m - 1` chained Groth16
//!   proofs whose adjacent Poseidon commitments match identically, generated and verified in
//!   parallel via `rayon`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use ark_bn254::{Bn254, Fr};
use ark_circom::{CircomCircuit, CircomConfig, CircomReduction};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_groth16::{
    prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, ProvingKey,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use num_bigint::{BigInt, BigUint, Sign};
use rand::rngs::OsRng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::poseidon::{decimal_to_fr, fr_to_decimal, poseidon2};

const CONTEXT_DOMAIN_TAG: &[u8] = b"V2V_CMP_CTX_v1";

thread_local! {
    /// Per-thread cached CircomConfig (WASM witness calculator + parsed R1CS).
    /// Avoids reloading R1CS and recompiling WASM on every Groth16 proof.
    static THREAD_CIRCOM_CFG: RefCell<Option<(PathBuf, CircomConfig<Fr>)>> = const { RefCell::new(None) };
}

fn fr_to_bigint(v: &Fr) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, &v.into_bigint().to_bytes_be())
}

/// Generate a fresh random BN254 `Fr` blinding salt.
pub fn random_salt() -> Fr {
    let mut rng = OsRng;
    Fr::rand(&mut rng)
}

/// Compute a hiding Poseidon(2) commitment to a 64-bit utility value with a given salt.
pub fn commit_utility_with_salt(utility: u64, salt: Fr) -> Fr {
    poseidon2(Fr::from(utility), salt)
}

/// Commit to a 64-bit utility value with a fresh random salt.
/// Returns `(commitment, salt)` as canonical BN254 `Fr` elements.
pub fn commit_utility(utility: u64) -> (Fr, Fr) {
    let salt = random_salt();
    let cm = commit_utility_with_salt(utility, salt);
    (cm, salt)
}

/// Compute a deterministic, domain-separated anti-replay context binding in BN254 `Fr`.
pub fn compute_context_id(
    round_id: u64,
    pl_id: u64,
    role: &str,
    actor_id: u64,
    cand_a: u64,
    cand_b: u64,
) -> Fr {
    let mut hasher = Sha256::new();
    hasher.update(CONTEXT_DOMAIN_TAG);
    hasher.update(round_id.to_be_bytes());
    hasher.update(pl_id.to_be_bytes());
    hasher.update((role.len() as u64).to_be_bytes());
    hasher.update(role.as_bytes());
    hasher.update(actor_id.to_be_bytes());
    hasher.update(cand_a.to_be_bytes());
    hasher.update(cand_b.to_be_bytes());
    let digest = hasher.finalize();
    Fr::from_be_bytes_mod_order(&digest)
}

/// A committed Groth16 proof that `utility_a > utility_b` (when `strict == true`)
/// or `utility_a >= utility_b` (when `strict == false`), bound to public Poseidon
/// commitments `cm_a`, `cm_b` and anti-replay `context_id`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ComparisonProof {
    pub round_id: u64,
    pub pl_id: u64,
    pub role: String,
    pub pid: u64,
    pub cid: u64,
    pub cm_a: String,
    pub cm_b: String,
    pub strict: bool,
    pub context_id: String,
    pub proof_hex: String,
}

/// Input tuple for a single committed comparison proof (used in single & batch proving).
#[derive(Clone, Debug)]
pub struct ComparisonRequest {
    pub round_id: u64,
    pub pl_id: u64,
    pub role: String,
    pub actor_id: u64,
    pub cand_a: u64,
    pub cand_b: u64,
    pub pid: u64,
    pub cid: u64,
    pub utility_a: u64,
    pub salt_a: Fr,
    pub utility_b: u64,
    pub salt_b: Fr,
    pub strict: bool,
}

/// Private witness for one candidate in a Gale-Shapley preference list.
#[derive(Clone, Debug)]
pub struct PreferenceCandidate {
    pub candidate_id: u64,
    pub utility: u64,
    pub salt: Fr,
    pub commitment: Fr,
}

impl PreferenceCandidate {
    /// Create a committed preference candidate with a fresh random Poseidon salt.
    pub fn new(candidate_id: u64, utility: u64) -> Self {
        let (commitment, salt) = commit_utility(utility);
        Self {
            candidate_id,
            utility,
            salt,
            commitment,
        }
    }
}

/// Zero-knowledge proof that a Gale-Shapley preference list `[c_1, ..., c_m]`
/// is honestly sorted according to the participant's private utility scores.
///
/// The coordinator learns ONLY the ordinal ranking `ordered_candidates` and opaque
/// Poseidon commitments `ordered_commitments` — NEVER the actual utility magnitudes.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PreferenceListProof {
    pub round_id: u64,
    pub pl_id: u64,
    pub role: String,
    pub actor_id: u64,
    /// `true` for consumers (ascending utility cost: c_1 <= c_2 <= ... <= c_m),
    /// `false` for providers (descending profit: c_1 >= c_2 >= ... >= c_m).
    pub ascending: bool,
    pub ordered_candidates: Vec<u64>,
    pub ordered_commitments: Vec<String>,
    pub adjacent_proofs: Vec<ComparisonProof>,
}

/// Loads Circom circuit artifacts once and caches the Groth16 proving key
/// and prepared verifying key in memory for fast, thread-safe proving and verification.
pub struct SnarkProver {
    r1cs_path: PathBuf,
    wasm_path: PathBuf,
    pk: ProvingKey<Bn254>,
    pvk: PreparedVerifyingKey<Bn254>,
}

impl SnarkProver {
    /// Create a new `SnarkProver` from the circuit build directory.
    ///
    /// Expects in `circuit_dir`:
    ///   - `comparison.r1cs`
    ///   - `comparison_js/comparison.wasm`
    ///   - `comparison_final.zkey`
    pub fn new(circuit_dir: &Path) -> Result<Self, String> {
        let r1cs_path = circuit_dir.join("comparison.r1cs");
        let wasm_path = circuit_dir
            .join("comparison_js")
            .join("comparison.wasm");
        let zkey_path = circuit_dir.join("comparison_final.zkey");

        if !r1cs_path.exists() {
            return Err(format!("missing: {}", r1cs_path.display()));
        }
        if !wasm_path.exists() {
            return Err(format!("missing: {}", wasm_path.display()));
        }
        if !zkey_path.exists() {
            return Err(format!("missing: {}", zkey_path.display()));
        }

        let zkey_file =
            File::open(&zkey_path).map_err(|e| format!("zkey open error: {}", e))?;
        let (pk, _) = ark_circom::read_zkey(&mut BufReader::new(zkey_file))
            .map_err(|e| format!("zkey read error: {}", e))?;
        let pvk = prepare_verifying_key(&pk.vk);

        Ok(Self {
            r1cs_path,
            wasm_path,
            pk,
            pvk,
        })
    }

    /// Build a populated `CircomCircuit` using the thread-local cached WASM witness
    /// calculator and parsed R1CS.
    ///
    /// Takes ownership out of the `RefCell` before running `CircomConfig::new` or WASM
    /// execution so `wasmer`'s internal Rayon work-stealing can never trigger a
    /// re-entrant `RefCell` borrow panic.
    fn build_circuit_cached(
        &self,
        inputs: HashMap<String, Vec<BigInt>>,
    ) -> Result<CircomCircuit<Fr>, String> {
        let cached = THREAD_CIRCOM_CFG.with(|cell| {
            let mut slot = cell.borrow_mut();
            match slot.take() {
                Some((p, cfg)) if p == self.wasm_path => Some(cfg),
                _ => None,
            }
        });

        let mut cfg = match cached {
            Some(c) => c,
            None => CircomConfig::<Fr>::new(&self.wasm_path, &self.r1cs_path)
                .map_err(|e| format!("CircomConfig error: {}", e))?,
        };

        let mut r1cs = cfg.r1cs.clone();
        r1cs.wire_mapping = None;
        let witness_res = cfg
            .wtns
            .calculate_witness_element::<Fr, _>(&mut cfg.store, inputs, false)
            .map_err(|e| format!("witness calculation error: {}", e));

        THREAD_CIRCOM_CFG.with(|cell| {
            *cell.borrow_mut() = Some((self.wasm_path.clone(), cfg));
        });

        let witness = witness_res?;
        Ok(CircomCircuit {
            r1cs,
            witness: Some(witness),
        })
    }

    /// Generate a committed Groth16 comparison proof for a `ComparisonRequest`.
    pub fn prove_committed(&self, req: &ComparisonRequest) -> Result<ComparisonProof, String> {
        if req.strict {
            if req.utility_a <= req.utility_b {
                return Err("utility_a must be strictly greater than utility_b".to_string());
            }
        } else if req.utility_a < req.utility_b {
            return Err("utility_a must be >= utility_b".to_string());
        }

        let cm_a = commit_utility_with_salt(req.utility_a, req.salt_a);
        let cm_b = commit_utility_with_salt(req.utility_b, req.salt_b);
        let context_id = compute_context_id(
            req.round_id,
            req.pl_id,
            &req.role,
            req.actor_id,
            req.cand_a,
            req.cand_b,
        );
        let strict_u64 = if req.strict { 1u64 } else { 0u64 };

        let mut inputs: HashMap<String, Vec<BigInt>> = HashMap::with_capacity(8);
        inputs.insert("utility_a".to_string(), vec![BigInt::from(req.utility_a)]);
        inputs.insert("salt_a".to_string(), vec![fr_to_bigint(&req.salt_a)]);
        inputs.insert("utility_b".to_string(), vec![BigInt::from(req.utility_b)]);
        inputs.insert("salt_b".to_string(), vec![fr_to_bigint(&req.salt_b)]);
        inputs.insert("cm_a".to_string(), vec![fr_to_bigint(&cm_a)]);
        inputs.insert("cm_b".to_string(), vec![fr_to_bigint(&cm_b)]);
        inputs.insert("strict".to_string(), vec![BigInt::from(strict_u64)]);
        inputs.insert("context_id".to_string(), vec![fr_to_bigint(&context_id)]);

        let circuit = self.build_circuit_cached(inputs)?;

        let proof = Groth16::<Bn254, CircomReduction>::create_random_proof_with_reduction(
            circuit,
            &self.pk,
            &mut OsRng,
        )
        .map_err(|e| format!("proof generation error: {}", e))?;

        let mut proof_bytes = Vec::new();
        proof
            .serialize_compressed(&mut proof_bytes)
            .map_err(|e| format!("proof serialization error: {}", e))?;

        Ok(ComparisonProof {
            round_id: req.round_id,
            pl_id: req.pl_id,
            role: req.role.clone(),
            pid: req.pid,
            cid: req.cid,
            cm_a: fr_to_decimal(&cm_a),
            cm_b: fr_to_decimal(&cm_b),
            strict: req.strict,
            context_id: fr_to_decimal(&context_id),
            proof_hex: hex::encode(proof_bytes),
        })
    }

    /// Convenience method: generate a committed strict Groth16 proof (`utility_a > utility_b`)
    /// with fresh random Poseidon salts for a `(pid, cid)` pair.
    pub fn prove_comparison(
        &self,
        pid: u64,
        cid: u64,
        utility_a: u64,
        utility_b: u64,
    ) -> Result<ComparisonProof, String> {
        let req = ComparisonRequest {
            round_id: 1,
            pl_id: 1,
            role: "provider".to_string(),
            actor_id: pid,
            cand_a: cid,
            cand_b: cid.wrapping_add(1),
            pid,
            cid,
            utility_a,
            salt_a: random_salt(),
            utility_b,
            salt_b: random_salt(),
            strict: true,
        };
        self.prove_committed(&req)
    }

    /// Verify a `ComparisonProof` using the cached `PreparedVerifyingKey` (~1–2 ms).
    ///
    /// Verifies the BN254 pairing equation against all 5 public circuit signals:
    ///   `[result=1, cm_a, cm_b, strict, context_id]`.
    pub fn verify_comparison(&self, proof: &ComparisonProof) -> Result<bool, String> {
        let proof_bytes =
            hex::decode(&proof.proof_hex).map_err(|e| format!("hex decode error: {}", e))?;
        let groth_proof = Proof::<Bn254>::deserialize_compressed(&proof_bytes[..])
            .map_err(|e| format!("proof deserialization error: {}", e))?;

        let cm_a = decimal_to_fr(&proof.cm_a)?;
        let cm_b = decimal_to_fr(&proof.cm_b)?;
        let strict_fr = Fr::from(if proof.strict { 1u64 } else { 0u64 });
        let context_fr = decimal_to_fr(&proof.context_id)?;

        // Public signal order matching comparison.sym wires 1..5:
        // [main.result, main.cm_a, main.cm_b, main.strict, main.context_id]
        let public_inputs = vec![Fr::from(1u64), cm_a, cm_b, strict_fr, context_fr];

        Groth16::<Bn254>::verify_proof(&self.pvk, &groth_proof, &public_inputs)
            .map_err(|e| format!("verification error: {}", e))
    }

    /// Verify a `ComparisonProof` AND assert exact expected commitments and context binding.
    pub fn verify_comparison_bound(
        &self,
        proof: &ComparisonProof,
        expected_cm_a: &str,
        expected_cm_b: &str,
        expected_strict: bool,
        expected_context_id: &str,
    ) -> Result<bool, String> {
        if proof.cm_a != expected_cm_a
            || proof.cm_b != expected_cm_b
            || proof.strict != expected_strict
            || proof.context_id != expected_context_id
        {
            return Ok(false);
        }
        self.verify_comparison(proof)
    }

    /// Generate a batch of committed Groth16 comparison proofs in parallel across CPU cores via `rayon`.
    pub fn prove_comparisons_batch(
        &self,
        requests: &[ComparisonRequest],
    ) -> Result<Vec<ComparisonProof>, String> {
        requests
            .par_iter()
            .map(|req| self.prove_committed(req))
            .collect()
    }

    /// Verify a batch of Groth16 comparison proofs in parallel via `rayon`.
    pub fn verify_comparisons_batch(&self, proofs: &[ComparisonProof]) -> Result<bool, String> {
        let results: Result<Vec<bool>, String> = proofs
            .par_iter()
            .map(|pf| self.verify_comparison(pf))
            .collect();
        Ok(results?.into_iter().all(|v| v))
    }

    /// Prove that `ordered` is honestly sorted according to private utilities:
    /// - `ascending == true` (consumers minimizing cost): `u[0] <= u[1] <= ... <= u[m-1]`
    ///   (each adjacent edge proves `u[t+1] >= u[t]`, with `cm_a = cm[t+1]`, `cm_b = cm[t]`)
    /// - `ascending == false` (providers maximizing profit): `u[0] >= u[1] >= ... >= u[m-1]`
    ///   (each adjacent edge proves `u[t] >= u[t+1]`, with `cm_a = cm[t]`, `cm_b = cm[t+1]`)
    ///
    /// Executes all `m - 1` Groth16 proofs in parallel via `rayon`.
    pub fn prove_preference_order(
        &self,
        round_id: u64,
        pl_id: u64,
        role: &str,
        actor_id: u64,
        ascending: bool,
        ordered: &[PreferenceCandidate],
    ) -> Result<PreferenceListProof, String> {
        let ordered_candidates: Vec<u64> = ordered.iter().map(|c| c.candidate_id).collect();
        let ordered_commitments: Vec<String> =
            ordered.iter().map(|c| fr_to_decimal(&c.commitment)).collect();

        if ordered.len() <= 1 {
            return Ok(PreferenceListProof {
                round_id,
                pl_id,
                role: role.to_string(),
                actor_id,
                ascending,
                ordered_candidates,
                ordered_commitments,
                adjacent_proofs: Vec::new(),
            });
        }

        let requests: Vec<ComparisonRequest> = (0..(ordered.len() - 1))
            .map(|t| {
                let left = &ordered[t];
                let right = &ordered[t + 1];
                // Circuit proves utility_a >= utility_b when strict == false.
                // For ascending order (left <= right): utility_a = right, utility_b = left.
                // For descending order (left >= right): utility_a = left, utility_b = right.
                let (a, b) = if ascending {
                    (right, left)
                } else {
                    (left, right)
                };
                let (pid, cid) = if role == "provider" {
                    (actor_id, left.candidate_id)
                } else {
                    (left.candidate_id, actor_id)
                };
                ComparisonRequest {
                    round_id,
                    pl_id,
                    role: role.to_string(),
                    actor_id,
                    cand_a: left.candidate_id,
                    cand_b: right.candidate_id,
                    pid,
                    cid,
                    utility_a: a.utility,
                    salt_a: a.salt,
                    utility_b: b.utility,
                    salt_b: b.salt,
                    strict: false,
                }
            })
            .collect();

        let adjacent_proofs = self.prove_comparisons_batch(&requests)?;

        Ok(PreferenceListProof {
            round_id,
            pl_id,
            role: role.to_string(),
            actor_id,
            ascending,
            ordered_candidates,
            ordered_commitments,
            adjacent_proofs,
        })
    }

    /// Verify an entire `PreferenceListProof` in parallel:
    /// 1. Checks commitment list length matches candidate list length and no duplicate candidates.
    /// 2. Verifies every adjacent proof binds the exact adjacent Poseidon commitments
    ///    (`cm[t]` and `cm[t+1]`) in the required direction (`ascending` vs descending)
    ///    with the exact anti-replay `context_id`.
    /// 3. Verifies all `m - 1` Groth16 proofs in parallel via `rayon`.
    pub fn verify_preference_order(&self, pf: &PreferenceListProof) -> Result<bool, String> {
        let m = pf.ordered_candidates.len();
        if pf.ordered_commitments.len() != m {
            return Ok(false);
        }
        if m <= 1 {
            return Ok(pf.adjacent_proofs.is_empty());
        }
        if pf.adjacent_proofs.len() != m - 1 {
            return Ok(false);
        }
        // Reject duplicate candidate IDs
        let mut seen = std::collections::HashSet::with_capacity(m);
        for &cid in &pf.ordered_candidates {
            if !seen.insert(cid) {
                return Ok(false);
            }
        }

        let checks: Result<Vec<bool>, String> = (0..(m - 1))
            .into_par_iter()
            .map(|t| {
                let edge_pf = &pf.adjacent_proofs[t];
                let (exp_cm_a, exp_cm_b) = if pf.ascending {
                    (&pf.ordered_commitments[t + 1], &pf.ordered_commitments[t])
                } else {
                    (&pf.ordered_commitments[t], &pf.ordered_commitments[t + 1])
                };
                let exp_ctx = fr_to_decimal(&compute_context_id(
                    pf.round_id,
                    pf.pl_id,
                    &pf.role,
                    pf.actor_id,
                    pf.ordered_candidates[t],
                    pf.ordered_candidates[t + 1],
                ));
                self.verify_comparison_bound(edge_pf, exp_cm_a, exp_cm_b, false, &exp_ctx)
            })
            .collect();

        Ok(checks?.into_iter().all(|v| v))
    }
}

/// Scale a finite non-negative floating-point utility into a 64-bit integer.
pub fn parse_u64_utility(val: f64, scale: f64) -> Result<u64, String> {
    if !val.is_finite() || val < 0.0 {
        return Err(format!("utility ({}) must be finite and non-negative", val));
    }
    let scaled = (val * scale).round();
    if scaled < 0.0 || scaled >= (u64::MAX as f64) {
        return Err(format!("scaled utility ({}) out of u64 range", scaled));
    }
    Ok(scaled as u64)
}

#[allow(dead_code)]
fn _assert_biguint_used(_: &BigUint) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const CIRCUIT_DIR: &str = "circuits/build";

    #[test]
    fn test_snark_valid() {
        let prover = SnarkProver::new(Path::new(CIRCUIT_DIR)).expect("load circuit");
        let proof = prover
            .prove_comparison(1, 2, 1000, 800)
            .expect("prove");
        let valid = prover.verify_comparison(&proof).expect("verify");
        assert!(valid, "valid committed comparison proof must verify");
    }

    #[test]
    fn test_snark_equal_strict_vs_nonstrict() {
        let prover = SnarkProver::new(Path::new(CIRCUIT_DIR)).expect("load circuit");
        // Strict mode rejects equal utilities
        assert!(
            prover.prove_comparison(1, 2, 1000, 1000).is_err(),
            "equal utilities must fail in strict mode"
        );
        // Non-strict mode accepts equal utilities (needed for Gale-Shapley ties)
        let req = ComparisonRequest {
            round_id: 1,
            pl_id: 3,
            role: "provider".to_string(),
            actor_id: 1,
            cand_a: 2,
            cand_b: 3,
            pid: 1,
            cid: 2,
            utility_a: 1000,
            salt_a: random_salt(),
            utility_b: 1000,
            salt_b: random_salt(),
            strict: false,
        };
        let proof = prover.prove_committed(&req).expect("prove >= tie");
        assert!(prover.verify_comparison(&proof).expect("verify"));
    }

    #[test]
    fn test_snark_less() {
        let prover = SnarkProver::new(Path::new(CIRCUIT_DIR)).expect("load circuit");
        let result = prover.prove_comparison(1, 2, 800, 1000);
        assert!(result.is_err(), "utility_a < utility_b must return Err");
    }

    #[test]
    fn test_snark_tamper_proof_and_public_inputs() {
        let prover = SnarkProver::new(Path::new(CIRCUIT_DIR)).expect("load circuit");
        let base_proof = prover
            .prove_comparison(1, 2, 1000, 800)
            .expect("prove");

        // 1. Tamper proof hex bytes
        let mut p1 = base_proof.clone();
        let mut bytes = hex::decode(&p1.proof_hex).expect("decode");
        bytes[0] ^= 0xFF;
        p1.proof_hex = hex::encode(bytes);
        if let Ok(valid) = prover.verify_comparison(&p1) {
            assert!(!valid, "tampered proof hex must fail");
        }

        // 2. Tamper cm_a (attempt to swap commitment without re-proving)
        let mut p2 = base_proof.clone();
        let (fake_cm, _) = commit_utility(9999);
        p2.cm_a = fr_to_decimal(&fake_cm);
        assert!(
            !prover.verify_comparison(&p2).expect("verify"),
            "swapped cm_a must fail Groth16 verification"
        );

        // 3. Tamper context_id (attempt to replay proof on another pair/round)
        let mut p3 = base_proof.clone();
        p3.context_id = fr_to_decimal(&compute_context_id(2, 1, "provider", 1, 2, 3));
        assert!(
            !prover.verify_comparison(&p3).expect("verify"),
            "replayed proof with different context_id must fail"
        );

        // 4. Flip strict bit
        let mut p4 = base_proof;
        p4.strict = false;
        assert!(
            !prover.verify_comparison(&p4).expect("verify"),
            "mutated strict public input must fail"
        );
    }

    #[test]
    fn test_snark_preference_list_order_and_tamper() {
        let prover = SnarkProver::new(Path::new(CIRCUIT_DIR)).expect("load circuit");

        // Consumer minimizing cost: ascending utilities [1200, 1500, 1500, 2400]
        let cands = vec![
            PreferenceCandidate::new(4, 1200),
            PreferenceCandidate::new(2, 1500),
            PreferenceCandidate::new(7, 1500), // tie!
            PreferenceCandidate::new(1, 2400),
        ];

        let mut pref_pf = prover
            .prove_preference_order(1, 5, "consumer", 10, true, &cands)
            .expect("prove preference order");
        assert_eq!(pref_pf.adjacent_proofs.len(), 3);
        assert!(
            prover.verify_preference_order(&pref_pf).expect("verify"),
            "honestly sorted consumer preference list must verify"
        );

        // Swapping two candidates breaks both commitment linkage and context_id
        pref_pf.ordered_candidates.swap(0, 1);
        assert!(
            !prover.verify_preference_order(&pref_pf).expect("verify"),
            "reordered preference list must fail verification"
        );
    }

    #[test]
    fn test_snark_missing_circuit() {
        let result = SnarkProver::new(Path::new("nonexistent/"));
        assert!(result.is_err(), "missing circuit dir must return Err");
    }

    #[test]
    fn test_snark_serde_roundtrip() {
        let prover = SnarkProver::new(Path::new(CIRCUIT_DIR)).expect("load circuit");
        let proof = prover
            .prove_comparison(1, 2, 1000, 800)
            .expect("prove");
        let json = serde_json::to_string(&proof).expect("serialize");
        let proof2: ComparisonProof = serde_json::from_str(&json).expect("deserialize");
        let valid = prover.verify_comparison(&proof2).expect("verify");
        assert!(valid, "roundtripped proof must verify");
    }
}
