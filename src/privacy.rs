//! V2V privacy layer: consumer/provider commitment packages, profit margin proofs,
//! energy sufficiency proofs, and round-level homomorphic settlement (`ZkpSum`) proofs.
//!
//! Invariants enforced across stages:
//! - Rejects negative, non-finite, or out-of-range f64 inputs before scaling to u64
//! - Enforces battery capacity conservation: `req + soc <= cap`
//! - Cross-checks top-level `cm_* == pf_*.cm` and `pf_*.bits == NN_BITS (20)`
//! - Coordinator threshold checks (`expected_min_price_cents`, `expected_margin_cents`)
//!   enforce public grid floor and profit margin policies
//! - Homomorphic commitment relations:
//!     * Consumer:   `cm_req · cm_soc · cm_headroom == cm_cap (mod P)`
//!     * Provider:   `cm_above_min · G^(min_price_scaled) == cm_price (mod P)`
//!     * Profit:     `cm_excess · G^(margin_scaled) == cm_profit (mod P)`
//!     * Sufficiency:`cm_surplus == cm_avail · cm_req^(-1) (mod P)`
//!     * Settlement: `prod(cm_req_i) == Cm(total_energy_wh, sum(r_req_i))` (`ZkpSum`)
//! - Private blinding witnesses (`ConsumerWitness`, `ProviderWitness`) remain local to
//!   each vehicle and are never serialized into coordinator proofs or the audit ledger.

use num_bigint::BigUint;
use num_traits::Num;
use serde::{Deserialize, Serialize};

use crate::group::PedersenCommitment;
use crate::proofs::{
    mod_sub, zkpcm_prove, zkpcm_verify, zkpnn_prove, zkpnn_verify, zkpsum_prove,
    zkpsum_verify_against_commitments, ZkpCmProof, ZkpNNProof, ZkpSumProof,
};

/// Scaling factor: kWh → Wh (integer).
pub const SCALE_E: u64 = 1000;

/// Scaling factor: cents → centi-cents (integer).
pub const SCALE_P: u64 = 100;

/// Number of bits for non-negativity proofs. Covers 0..1,048,575.
pub const NN_BITS: u8 = 20;

fn scale_non_negative(val: f64, scale: u64, field: &str) -> Result<u64, String> {
    if !val.is_finite() || val < 0.0 {
        return Err(format!("{} ({}) must be finite and non-negative", field, val));
    }
    let scaled = (val * scale as f64).round();
    let max_val = (1u64 << NN_BITS) as f64;
    if scaled >= max_val {
        return Err(format!(
            "{} scaled ({}) exceeds {}-bit range",
            field, scaled, NN_BITS
        ));
    }
    Ok(scaled as u64)
}

pub fn parse_cm(s: &str) -> Option<BigUint> {
    BigUint::from_str_radix(s, 10).ok()
}

fn verify_nn_bound(pc: &PedersenCommitment, expected_cm: &str, pf: &ZkpNNProof) -> bool {
    pf.bits == NN_BITS && pf.cm.to_str_radix(10) == expected_cm && zkpnn_verify(pc, pf)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Consumer commitment package (Stage 2)
// ═══════════════════════════════════════════════════════════════════════════════

/// Private secret witness kept locally by the consumer EV (NEVER sent to the coordinator).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ConsumerWitness {
    pub cid: u64,
    pub req_wh: u64,
    pub soc_wh: u64,
    pub headroom_wh: u64,
    pub cap_wh: u64,
    pub r_req: String,
    pub r_soc: String,
    pub r_headroom: String,
    pub r_cap: String,
    pub cm_req: String,
}

impl ConsumerWitness {
    pub fn r_req_biguint(&self) -> Result<BigUint, String> {
        parse_cm(&self.r_req).ok_or_else(|| "invalid r_req in ConsumerWitness".to_string())
    }
}

/// Privacy-preserving commitment of a consumer's private battery state.
///
/// Proves `0 <= req < 2^20`, `0 <= soc < 2^20`, `0 <= headroom < 2^20`, and
/// homomorphically binds `cm_req · cm_soc · cm_headroom == cm_cap (mod P)`.
/// Because `3 · 2^20 << Q`, this mathematically guarantees `req + soc <= cap`
/// (preventing battery overcharging and proving both `req <= cap` and `soc <= cap`)
/// without revealing `req`, `soc`, `headroom`, or `cap`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ConsumerProofPackage {
    pub cid: u64,
    pub cm_req: String,
    pub cm_soc: String,
    pub cm_headroom: String,
    pub cm_cap: String,
    pub pf_req_nn: ZkpNNProof,
    pub pf_soc_nn: ZkpNNProof,
    pub pf_headroom_nn: ZkpNNProof,
}

/// Commit a consumer's private data and return BOTH the coordinator-facing
/// `ConsumerProofPackage` and the vehicle-private `ConsumerWitness`.
pub fn consumer_commit_with_witness(
    pc: &PedersenCommitment,
    cid: u64,
    req_kwh: f64,
    soc_kwh: f64,
    cap_kwh: f64,
) -> Result<(ConsumerProofPackage, ConsumerWitness), String> {
    let req = scale_non_negative(req_kwh, SCALE_E, "req_kwh")?;
    let soc = scale_non_negative(soc_kwh, SCALE_E, "soc_kwh")?;
    let cap = scale_non_negative(cap_kwh, SCALE_E, "cap_kwh")?;
    let req_plus_soc = req
        .checked_add(soc)
        .ok_or_else(|| "req_kwh + soc_kwh overflow".to_string())?;
    let headroom = cap.checked_sub(req_plus_soc).ok_or_else(|| {
        format!(
            "req_kwh ({}) + soc_kwh ({}) exceeds battery capacity cap_kwh ({})",
            req_kwh, soc_kwh, cap_kwh
        )
    })?;

    let req_bu = BigUint::from(req);
    let soc_bu = BigUint::from(soc);
    let headroom_bu = BigUint::from(headroom);

    let (cm_req_val, r_req) = pc.commit_with_random(&req_bu);
    let (cm_soc_val, r_soc) = pc.commit_with_random(&soc_bu);
    let (cm_headroom_val, r_headroom) = pc.commit_with_random(&headroom_bu);

    // Homomorphic battery conservation:
    //   cm_cap = cm_req · cm_soc · cm_headroom (mod P)
    //          = Cm(req + soc + headroom, r_req + r_soc + r_headroom)
    let cm_req_soc = pc.mul(&cm_req_val, &cm_soc_val);
    let cm_cap_val = pc.mul(&cm_req_soc, &cm_headroom_val);
    let r_cap = (&r_req + &r_soc + &r_headroom) % &pc.q;

    let pf_req_nn = zkpnn_prove(pc, &req_bu, &r_req, NN_BITS)?;
    let pf_soc_nn = zkpnn_prove(pc, &soc_bu, &r_soc, NN_BITS)?;
    let pf_headroom_nn = zkpnn_prove(pc, &headroom_bu, &r_headroom, NN_BITS)?;

    let cm_req_str = cm_req_val.to_str_radix(10);
    let pkg = ConsumerProofPackage {
        cid,
        cm_req: cm_req_str.clone(),
        cm_soc: cm_soc_val.to_str_radix(10),
        cm_headroom: cm_headroom_val.to_str_radix(10),
        cm_cap: cm_cap_val.to_str_radix(10),
        pf_req_nn,
        pf_soc_nn,
        pf_headroom_nn,
    };
    let witness = ConsumerWitness {
        cid,
        req_wh: req,
        soc_wh: soc,
        headroom_wh: headroom,
        cap_wh: cap,
        r_req: r_req.to_str_radix(10),
        r_soc: r_soc.to_str_radix(10),
        r_headroom: r_headroom.to_str_radix(10),
        r_cap: r_cap.to_str_radix(10),
        cm_req: cm_req_str,
    };

    Ok((pkg, witness))
}

/// Convenience wrapper returning only the public `ConsumerProofPackage`.
pub fn consumer_commit(
    pc: &PedersenCommitment,
    cid: u64,
    req_kwh: f64,
    soc_kwh: f64,
    cap_kwh: f64,
) -> Result<ConsumerProofPackage, String> {
    consumer_commit_with_witness(pc, cid, req_kwh, soc_kwh, cap_kwh).map(|(pkg, _)| pkg)
}

/// Verify a consumer's commitment package:
/// 1. All 3 ZkpNN proofs pass with `NN_BITS == 20` and matching top-level `cm_*` fields
/// 2. Homomorphic battery conservation: `cm_req · cm_soc · cm_headroom == cm_cap (mod P)`
pub fn verify_consumer_commitment(pc: &PedersenCommitment, pkg: &ConsumerProofPackage) -> bool {
    if !verify_nn_bound(pc, &pkg.cm_req, &pkg.pf_req_nn)
        || !verify_nn_bound(pc, &pkg.cm_soc, &pkg.pf_soc_nn)
        || !verify_nn_bound(pc, &pkg.cm_headroom, &pkg.pf_headroom_nn)
    {
        return false;
    }

    let cm_cap = match parse_cm(&pkg.cm_cap) {
        Some(v) if pc.is_valid_element(&v) => v,
        _ => return false,
    };
    let prod = pc.mul(
        &pc.mul(&pkg.pf_req_nn.cm, &pkg.pf_soc_nn.cm),
        &pkg.pf_headroom_nn.cm,
    );
    prod == cm_cap
}

// ═══════════════════════════════════════════════════════════════════════════════
// Provider commitment package (Stage 3)
// ═══════════════════════════════════════════════════════════════════════════════

/// Private secret witness kept locally by the provider EV (NEVER sent to the coordinator).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProviderWitness {
    pub pid: u64,
    pub avail_wh: u64,
    pub price_cc: u64,
    pub r_avail: String,
    pub r_price: String,
    pub cm_avail: String,
    pub cm_price: String,
}

impl ProviderWitness {
    pub fn r_avail_biguint(&self) -> Result<BigUint, String> {
        parse_cm(&self.r_avail).ok_or_else(|| "invalid r_avail in ProviderWitness".to_string())
    }
}

/// Privacy-preserving commitment of a provider's private data.
///
/// Proves `avail >= 0`, `price >= min_price` (grid floor `Po`), knowledge of price opening,
/// and homomorphically binds `cm_above_min · G^(min_price_scaled) == cm_price (mod P)`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProviderProofPackage {
    pub pid: u64,
    pub min_price_cents: f64,
    pub cm_avail: String,
    pub cm_price: String,
    pub cm_above_min: String,
    pub pf_avail_nn: ZkpNNProof,
    pub pf_above_min_nn: ZkpNNProof,
    pub pf_price_cm: ZkpCmProof,
}

/// Commit a provider's private data and return BOTH the coordinator-facing
/// `ProviderProofPackage` and the vehicle-private `ProviderWitness`.
pub fn provider_commit_with_witness(
    pc: &PedersenCommitment,
    pid: u64,
    avail_kwh: f64,
    price_cents: f64,
    min_price_cents: f64,
) -> Result<(ProviderProofPackage, ProviderWitness), String> {
    let avail = scale_non_negative(avail_kwh, SCALE_E, "avail_kwh")?;
    let price = scale_non_negative(price_cents, SCALE_P, "price_cents")?;
    let min_price = scale_non_negative(min_price_cents, SCALE_P, "min_price_cents")?;
    let above_min = price.checked_sub(min_price).ok_or_else(|| {
        format!(
            "price_cents ({}) < min_price_cents ({})",
            price_cents, min_price_cents
        )
    })?;

    let avail_bu = BigUint::from(avail);
    let price_bu = BigUint::from(price);
    let above_min_bu = BigUint::from(above_min);

    let (cm_avail_val, r_avail) = pc.commit_with_random(&avail_bu);
    // Reuse r_price for cm_above_min so cm_above_min · G^(min_price) == cm_price (mod P)
    let (cm_price_val, r_price) = pc.commit_with_random(&price_bu);
    let cm_above_min_val = pc.commit(&above_min_bu, &r_price);

    let pf_avail_nn = zkpnn_prove(pc, &avail_bu, &r_avail, NN_BITS)?;
    let pf_above_min_nn = zkpnn_prove(pc, &above_min_bu, &r_price, NN_BITS)?;
    let pf_price_cm = zkpcm_prove(pc, &price_bu, &r_price);

    let cm_avail_str = cm_avail_val.to_str_radix(10);
    let cm_price_str = cm_price_val.to_str_radix(10);

    let pkg = ProviderProofPackage {
        pid,
        min_price_cents,
        cm_avail: cm_avail_str.clone(),
        cm_price: cm_price_str.clone(),
        cm_above_min: cm_above_min_val.to_str_radix(10),
        pf_avail_nn,
        pf_above_min_nn,
        pf_price_cm,
    };
    let witness = ProviderWitness {
        pid,
        avail_wh: avail,
        price_cc: price,
        r_avail: r_avail.to_str_radix(10),
        r_price: r_price.to_str_radix(10),
        cm_avail: cm_avail_str,
        cm_price: cm_price_str,
    };

    Ok((pkg, witness))
}

/// Convenience wrapper returning only the public `ProviderProofPackage`.
pub fn provider_commit(
    pc: &PedersenCommitment,
    pid: u64,
    avail_kwh: f64,
    price_cents: f64,
    min_price_cents: f64,
) -> Result<ProviderProofPackage, String> {
    provider_commit_with_witness(pc, pid, avail_kwh, price_cents, min_price_cents)
        .map(|(pkg, _)| pkg)
}

/// Verify a provider's commitment package against its embedded `min_price_cents`.
pub fn verify_provider_commitment(pc: &PedersenCommitment, pkg: &ProviderProofPackage) -> bool {
    if !verify_nn_bound(pc, &pkg.cm_avail, &pkg.pf_avail_nn)
        || !verify_nn_bound(pc, &pkg.cm_above_min, &pkg.pf_above_min_nn)
    {
        return false;
    }
    if pkg.pf_price_cm.cm.to_str_radix(10) != pkg.cm_price || !zkpcm_verify(pc, &pkg.pf_price_cm) {
        return false;
    }

    let min_price = match scale_non_negative(pkg.min_price_cents, SCALE_P, "min_price_cents") {
        Ok(v) => BigUint::from(v),
        Err(_) => return false,
    };
    let g_min = pc.g.modpow(&min_price, &pc.p);
    pc.mul(&pkg.pf_above_min_nn.cm, &g_min) == pkg.pf_price_cm.cm
}

/// Coordinator-side provider verification enforcing the public system grid floor `expected_min_price_cents`.
/// Prevents a dishonest provider from submitting a proof with a lowered `min_price_cents` field.
pub fn verify_provider_commitment_with_floor(
    pc: &PedersenCommitment,
    pkg: &ProviderProofPackage,
    expected_min_price_cents: f64,
) -> bool {
    let expected_scaled =
        match scale_non_negative(expected_min_price_cents, SCALE_P, "expected_min_price_cents") {
            Ok(v) => v,
            Err(_) => return false,
        };
    let pkg_scaled = match scale_non_negative(pkg.min_price_cents, SCALE_P, "min_price_cents") {
        Ok(v) => v,
        Err(_) => return false,
    };
    pkg_scaled >= expected_scaled && verify_provider_commitment(pc, pkg)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Profit margin proof (Stage 4)
// ═══════════════════════════════════════════════════════════════════════════════

/// Privacy-preserving proof that `profit >= margin` for a `(pid, cid, pl_id)` candidate pair.
///
/// Cryptographically binds `cm_excess · G^(margin_scaled) == cm_profit (mod P)`, proves
/// `0 <= excess < 2^20` via `ZkpNN`, and proves opening knowledge of `cm_profit` via `ZkpCm`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProfitProof {
    pub pid: u64,
    pub cid: u64,
    pub pl_id: u64,
    pub margin_cents: f64,
    pub cm_profit: String,
    pub cm_excess: String,
    pub pf_above_margin: ZkpNNProof,
    pub pf_profit_cm: ZkpCmProof,
}

/// Prove `profit_cents >= margin_cents` for a `(pid, cid, pl_id)` evaluation.
pub fn prove_profit_above_margin_at_pl(
    pc: &PedersenCommitment,
    pid: u64,
    cid: u64,
    pl_id: u64,
    profit_cents: f64,
    margin_cents: f64,
) -> Option<ProfitProof> {
    let profit = scale_non_negative(profit_cents, SCALE_P, "profit_cents").ok()?;
    let margin = scale_non_negative(margin_cents, SCALE_P, "margin_cents").ok()?;
    let excess = profit.checked_sub(margin)?;

    let profit_bu = BigUint::from(profit);
    let excess_bu = BigUint::from(excess);

    // Reuse r_profit so cm_excess · G^(margin) == cm_profit (mod P)
    let (cm_profit_val, r_profit) = pc.commit_with_random(&profit_bu);
    let cm_excess_val = pc.commit(&excess_bu, &r_profit);

    let pf_above_margin = zkpnn_prove(pc, &excess_bu, &r_profit, NN_BITS).ok()?;
    let pf_profit_cm = zkpcm_prove(pc, &profit_bu, &r_profit);

    Some(ProfitProof {
        pid,
        cid,
        pl_id,
        margin_cents,
        cm_profit: cm_profit_val.to_str_radix(10),
        cm_excess: cm_excess_val.to_str_radix(10),
        pf_above_margin,
        pf_profit_cm,
    })
}

/// Convenience wrapper with default `pl_id = 0`.
pub fn prove_profit_above_margin(
    pc: &PedersenCommitment,
    pid: u64,
    cid: u64,
    profit_cents: f64,
    margin_cents: f64,
) -> Option<ProfitProof> {
    prove_profit_above_margin_at_pl(pc, pid, cid, 0, profit_cents, margin_cents)
}

/// Verify a `ProfitProof` against its embedded `margin_cents`:
/// 1. `pf_above_margin` verifies `excess ∈ [0, 2^20)` matching `cm_excess`
/// 2. `pf_profit_cm` verifies knowledge of `(profit, r_profit)` matching `cm_profit`
/// 3. Homomorphic margin binding: `cm_excess · G^(margin_scaled) == cm_profit (mod P)`
pub fn verify_profit(pc: &PedersenCommitment, proof: &ProfitProof) -> bool {
    if !verify_nn_bound(pc, &proof.cm_excess, &proof.pf_above_margin) {
        return false;
    }
    if proof.pf_profit_cm.cm.to_str_radix(10) != proof.cm_profit
        || !zkpcm_verify(pc, &proof.pf_profit_cm)
    {
        return false;
    }
    let margin = match scale_non_negative(proof.margin_cents, SCALE_P, "margin_cents") {
        Ok(v) => BigUint::from(v),
        Err(_) => return false,
    };
    let g_margin = pc.g.modpow(&margin, &pc.p);
    pc.mul(&proof.pf_above_margin.cm, &g_margin) == proof.pf_profit_cm.cm
}

/// Coordinator-side profit verification enforcing the system policy `expected_margin_cents`.
pub fn verify_profit_with_margin(
    pc: &PedersenCommitment,
    proof: &ProfitProof,
    expected_margin_cents: f64,
) -> bool {
    let exp_scaled =
        match scale_non_negative(expected_margin_cents, SCALE_P, "expected_margin_cents") {
            Ok(v) => v,
            Err(_) => return false,
        };
    let pf_scaled = match scale_non_negative(proof.margin_cents, SCALE_P, "margin_cents") {
        Ok(v) => v,
        Err(_) => return false,
    };
    pf_scaled >= exp_scaled && verify_profit(pc, proof)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Energy sufficiency proof (Stage 5)
// ═══════════════════════════════════════════════════════════════════════════════

/// Proof that a provider has sufficient energy for a matched consumer (`avail - req >= 0`)
/// without exposing either `avail` or `req` in plaintext.
///
/// When generated in linked mode (`prove_sufficient_energy_linked`), `cm_avail` and `cm_req`
/// are bound homomorphically: `cm_surplus == cm_avail · cm_req^(-1) (mod P)`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SufficiencyProof {
    pub pid: u64,
    pub cid: u64,
    pub cm_surplus: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cm_avail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cm_req: Option<String>,
    pub pf_surplus_nn: ZkpNNProof,
}

/// Standalone sufficiency proof (stateless mode when prior blinding factors are unavailable).
pub fn prove_sufficient_energy(
    pc: &PedersenCommitment,
    pid: u64,
    cid: u64,
    avail_kwh: f64,
    req_kwh: f64,
) -> Option<SufficiencyProof> {
    let avail = scale_non_negative(avail_kwh, SCALE_E, "avail_kwh").ok()?;
    let req = scale_non_negative(req_kwh, SCALE_E, "req_kwh").ok()?;
    let surplus = avail.checked_sub(req)?;

    let surplus_bu = BigUint::from(surplus);
    let (cm_surplus_val, r_surplus) = pc.commit_with_random(&surplus_bu);
    let pf_surplus_nn = zkpnn_prove(pc, &surplus_bu, &r_surplus, NN_BITS).ok()?;

    Some(SufficiencyProof {
        pid,
        cid,
        cm_surplus: cm_surplus_val.to_str_radix(10),
        cm_avail: None,
        cm_req: None,
        pf_surplus_nn,
    })
}

/// Cross-stage homomorphically linked sufficiency proof:
/// Derives `r_surplus = (r_avail - r_req) mod Q` so that:
///   `cm_surplus == cm_avail · cm_req^(-1) (mod P)`
/// binding the surplus proof directly to the provider's `cm_avail` and consumer's `cm_req`.
pub fn prove_sufficient_energy_linked(
    pc: &PedersenCommitment,
    pid: u64,
    cid: u64,
    avail_kwh: f64,
    r_avail: &BigUint,
    req_kwh: f64,
    r_req: &BigUint,
) -> Option<SufficiencyProof> {
    let avail = scale_non_negative(avail_kwh, SCALE_E, "avail_kwh").ok()?;
    let req = scale_non_negative(req_kwh, SCALE_E, "req_kwh").ok()?;
    let surplus = avail.checked_sub(req)?;

    let r_surplus = mod_sub(r_avail, r_req, &pc.q);
    let avail_bu = BigUint::from(avail);
    let req_bu = BigUint::from(req);
    let surplus_bu = BigUint::from(surplus);

    let cm_avail_val = pc.commit(&avail_bu, r_avail);
    let cm_req_val = pc.commit(&req_bu, r_req);
    let cm_surplus_val = pc.commit(&surplus_bu, &r_surplus);
    let pf_surplus_nn = zkpnn_prove(pc, &surplus_bu, &r_surplus, NN_BITS).ok()?;

    Some(SufficiencyProof {
        pid,
        cid,
        cm_surplus: cm_surplus_val.to_str_radix(10),
        cm_avail: Some(cm_avail_val.to_str_radix(10)),
        cm_req: Some(cm_req_val.to_str_radix(10)),
        pf_surplus_nn,
    })
}

/// Verify a standalone sufficiency proof.
pub fn verify_sufficiency(pc: &PedersenCommitment, proof: &SufficiencyProof) -> bool {
    verify_nn_bound(pc, &proof.cm_surplus, &proof.pf_surplus_nn)
}

/// Verify a cross-stage linked sufficiency proof against registered
/// `cm_avail` (Stage 3) and `cm_req` (Stage 2) commitments.
pub fn verify_sufficiency_linked(
    pc: &PedersenCommitment,
    proof: &SufficiencyProof,
    cm_avail: &BigUint,
    cm_req: &BigUint,
) -> bool {
    if !pc.is_valid_element(cm_avail) || !pc.is_valid_element(cm_req) {
        return false;
    }
    if let Some(ref ca) = proof.cm_avail {
        if ca != &cm_avail.to_str_radix(10) {
            return false;
        }
    }
    if let Some(ref cr) = proof.cm_req {
        if cr != &cm_req.to_str_radix(10) {
            return false;
        }
    }
    let cm_req_inv = match pc.checked_modinv_p(cm_req) {
        Some(v) => v,
        None => return false,
    };
    let expected_surplus = pc.mul(cm_avail, &cm_req_inv);
    proof.pf_surplus_nn.cm == expected_surplus && verify_sufficiency(pc, proof)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Round settlement conservation proof (Stage 6 — ZkpSum)
// ═══════════════════════════════════════════════════════════════════════════════

/// Homomorphic conservation proof for a V2V matching round:
/// proves that the sum of all matched consumers' hidden required charges (committed
/// in Stage 2) equals `total_energy_wh` without revealing individual demands.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RoundSettlementProof {
    pub round_id: u64,
    pub matched_cids: Vec<u64>,
    pub matched_pids: Vec<u64>,
    pub total_energy_wh: u64,
    pub sum_proof: ZkpSumProof,
}

/// Generate a round-level energy conservation proof over matched consumer witnesses.
pub fn prove_round_settlement(
    pc: &PedersenCommitment,
    round_id: u64,
    matched_cids: Vec<u64>,
    matched_pids: Vec<u64>,
    req_wh_values: &[u64],
    r_req_values: &[BigUint],
) -> Result<RoundSettlementProof, String> {
    if matched_cids.len() != matched_pids.len()
        || matched_cids.len() != req_wh_values.len()
        || matched_cids.len() != r_req_values.len()
    {
        return Err("prove_round_settlement: mismatched slice lengths".to_string());
    }
    let vals: Vec<BigUint> = req_wh_values.iter().map(|&v| BigUint::from(v)).collect();
    let total_energy_wh: u64 = req_wh_values
        .iter()
        .try_fold(0u64, |acc, &v| acc.checked_add(v))
        .ok_or_else(|| "total_energy_wh overflow".to_string())?;
    let sum_proof = zkpsum_prove(pc, &vals, r_req_values)?;
    Ok(RoundSettlementProof {
        round_id,
        matched_cids,
        matched_pids,
        total_energy_wh,
        sum_proof,
    })
}

/// Verify a `RoundSettlementProof` against the exact Stage-2 `cm_req` commitments
/// registered by the matched consumers.
pub fn verify_round_settlement(
    pc: &PedersenCommitment,
    proof: &RoundSettlementProof,
    expected_cm_reqs: &[BigUint],
) -> bool {
    if proof.matched_cids.len() != proof.matched_pids.len()
        || proof.matched_cids.len() != expected_cm_reqs.len()
    {
        return false;
    }
    proof.sum_proof.total == BigUint::from(proof.total_energy_wh)
        && zkpsum_verify_against_commitments(pc, &proof.sum_proof, expected_cm_reqs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_consumer_typical_valid() {
        let pc = PedersenCommitment::new();
        let (pkg, wit) = consumer_commit_with_witness(&pc, 1, 30.0, 15.0, 75.0).expect("commit");
        assert!(verify_consumer_commitment(&pc, &pkg));
        assert_eq!(pkg.cid, 1);
        assert_eq!(wit.headroom_wh, 30_000);
    }

    #[test]
    fn test_consumer_req_exceeds_cap() {
        let pc = PedersenCommitment::new();
        assert!(consumer_commit(&pc, 1, 80.0, 15.0, 75.0).is_err());
    }

    #[test]
    fn test_consumer_rejects_battery_overcharge_req_plus_soc_gt_cap() {
        let pc = PedersenCommitment::new();
        // 30 kWh req + 60 kWh soc = 90 kWh > 75 kWh battery capacity — MUST be rejected!
        assert!(consumer_commit(&pc, 1, 30.0, 60.0, 75.0).is_err());
        // Exact full charge (60 + 15 == 75) MUST succeed!
        let pkg = consumer_commit(&pc, 1, 60.0, 15.0, 75.0).expect("exact full charge");
        assert!(verify_consumer_commitment(&pc, &pkg));
    }

    #[test]
    fn test_consumer_rejects_negative_inputs() {
        let pc = PedersenCommitment::new();
        assert!(consumer_commit(&pc, 1, -5.0, 15.0, 75.0).is_err());
        assert!(consumer_commit(&pc, 1, 10.0, -1.0, 75.0).is_err());
        assert!(consumer_commit(&pc, 1, f64::NAN, 10.0, 75.0).is_err());
    }

    #[test]
    fn test_consumer_rejects_swapped_cm_or_bad_cap_link() {
        let pc = PedersenCommitment::new();
        let mut pkg = consumer_commit(&pc, 1, 30.0, 15.0, 75.0).expect("commit");
        pkg.cm_cap = "12345".to_string();
        assert!(!verify_consumer_commitment(&pc, &pkg));
    }

    #[test]
    fn test_consumer_zero_req() {
        let pc = PedersenCommitment::new();
        let pkg = consumer_commit(&pc, 2, 0.0, 10.0, 75.0).expect("commit");
        assert!(verify_consumer_commitment(&pc, &pkg));
    }

    #[test]
    fn test_consumer_serde_roundtrip() {
        let pc = PedersenCommitment::new();
        let pkg = consumer_commit(&pc, 3, 25.0, 12.0, 60.0).expect("commit");
        let json = serde_json::to_string(&pkg).expect("serialize");
        let pkg2: ConsumerProofPackage = serde_json::from_str(&json).expect("deserialize");
        assert!(verify_consumer_commitment(&pc, &pkg2));
    }

    #[test]
    fn test_provider_typical_valid_and_floor_enforcement() {
        let pc = PedersenCommitment::new();
        let pkg = provider_commit(&pc, 10, 50.0, 15.0, 8.0).expect("commit");
        assert!(verify_provider_commitment(&pc, &pkg));
        assert!(verify_provider_commitment_with_floor(&pc, &pkg, 8.0));
        // Dishonest provider committing against a lowered floor (5.0 < policy 8.0) must be rejected
        let low_floor_pkg = provider_commit(&pc, 10, 50.0, 6.0, 5.0).expect("commit low");
        assert!(verify_provider_commitment(&pc, &low_floor_pkg));
        assert!(!verify_provider_commitment_with_floor(&pc, &low_floor_pkg, 8.0));
    }

    #[test]
    fn test_provider_price_below_min() {
        let pc = PedersenCommitment::new();
        assert!(provider_commit(&pc, 10, 50.0, 5.0, 8.0).is_err());
    }

    #[test]
    fn test_provider_rejects_broken_price_link() {
        let pc = PedersenCommitment::new();
        let mut pkg = provider_commit(&pc, 10, 50.0, 15.0, 8.0).expect("commit");
        pkg.min_price_cents = 10.0;
        assert!(!verify_provider_commitment(&pc, &pkg));
    }

    #[test]
    fn test_provider_serde_roundtrip() {
        let pc = PedersenCommitment::new();
        let pkg = provider_commit(&pc, 11, 40.0, 12.0, 8.0).expect("commit");
        let json = serde_json::to_string(&pkg).expect("serialize");
        let pkg2: ProviderProofPackage = serde_json::from_str(&json).expect("deserialize");
        assert!(verify_provider_commitment(&pc, &pkg2));
    }

    #[test]
    fn test_sufficient_enough() {
        let pc = PedersenCommitment::new();
        let proof = prove_sufficient_energy(&pc, 10, 1, 50.0, 30.0).expect("some");
        assert!(verify_sufficiency(&pc, &proof));
    }

    #[test]
    fn test_sufficient_not_enough() {
        let pc = PedersenCommitment::new();
        assert!(prove_sufficient_energy(&pc, 10, 1, 20.0, 30.0).is_none());
    }

    #[test]
    fn test_sufficient_exact_zero_surplus() {
        let pc = PedersenCommitment::new();
        let proof = prove_sufficient_energy(&pc, 10, 1, 30.0, 30.0).expect("some");
        assert!(verify_sufficiency(&pc, &proof));
    }

    #[test]
    fn test_sufficient_linked_cross_stage() {
        let pc = PedersenCommitment::new();
        let (cpkg, cwit) = consumer_commit_with_witness(&pc, 1, 30.0, 15.0, 75.0).expect("c");
        let (ppkg, pwit) = provider_commit_with_witness(&pc, 10, 50.0, 15.0, 8.0).expect("p");

        let r_avail = pwit.r_avail_biguint().unwrap();
        let r_req = cwit.r_req_biguint().unwrap();
        let cm_avail = parse_cm(&ppkg.cm_avail).unwrap();
        let cm_req = parse_cm(&cpkg.cm_req).unwrap();

        let proof = prove_sufficient_energy_linked(&pc, 10, 1, 50.0, &r_avail, 30.0, &r_req)
            .expect("linked proof");
        assert!(verify_sufficiency_linked(&pc, &proof, &cm_avail, &cm_req));

        let (other_cm, _) = pc.commit_with_random(&BigUint::from(10_000u64));
        assert!(!verify_sufficiency_linked(&pc, &proof, &other_cm, &cm_req));
    }

    #[test]
    fn test_sufficient_serde_roundtrip() {
        let pc = PedersenCommitment::new();
        let proof = prove_sufficient_energy(&pc, 10, 1, 50.0, 25.0).expect("prove");
        let json = serde_json::to_string(&proof).expect("serialize");
        let proof2: SufficiencyProof = serde_json::from_str(&json).expect("deserialize");
        assert!(verify_sufficiency(&pc, &proof2));
    }

    #[test]
    fn test_profit_above_and_homomorphic_margin_binding() {
        let pc = PedersenCommitment::new();
        let mut proof = prove_profit_above_margin_at_pl(&pc, 10, 1, 5, 85.0, 30.0).expect("some");
        assert!(verify_profit(&pc, &proof));
        assert!(verify_profit_with_margin(&pc, &proof, 30.0));

        // Lowered margin claim (10.0 < policy 30.0) must be rejected by coordinator verifier
        let low_margin = prove_profit_above_margin(&pc, 10, 1, 20.0, 10.0).expect("low");
        assert!(!verify_profit_with_margin(&pc, &low_margin, 30.0));

        // Mutating margin_cents breaks cm_excess * G^margin == cm_profit
        proof.margin_cents = 31.0;
        assert!(!verify_profit(&pc, &proof));
    }

    #[test]
    fn test_profit_below() {
        let pc = PedersenCommitment::new();
        assert!(prove_profit_above_margin(&pc, 10, 1, 10.0, 30.0).is_none());
    }

    #[test]
    fn test_profit_serde_roundtrip() {
        let pc = PedersenCommitment::new();
        let proof = prove_profit_above_margin(&pc, 10, 1, 100.0, 30.0).expect("prove");
        let json = serde_json::to_string(&proof).expect("serialize");
        let proof2: ProfitProof = serde_json::from_str(&json).expect("deserialize");
        assert!(verify_profit(&pc, &proof2));
    }

    #[test]
    fn test_round_settlement_conservation() {
        let pc = PedersenCommitment::new();
        let (c1, w1) = consumer_commit_with_witness(&pc, 1, 20.0, 10.0, 60.0).unwrap();
        let (c2, w2) = consumer_commit_with_witness(&pc, 2, 35.5, 12.0, 75.0).unwrap();

        let expected_cms = vec![
            parse_cm(&c1.cm_req).unwrap(),
            parse_cm(&c2.cm_req).unwrap(),
        ];
        let settlement = prove_round_settlement(
            &pc,
            1,
            vec![1, 2],
            vec![10, 11],
            &[w1.req_wh, w2.req_wh],
            &[w1.r_req_biguint().unwrap(), w2.r_req_biguint().unwrap()],
        )
        .expect("settlement");

        assert_eq!(settlement.total_energy_wh, 55_500);
        assert!(verify_round_settlement(&pc, &settlement, &expected_cms));

        // Wrong registry commitment must fail verification
        let (fake_cm, _) = pc.commit_with_random(&BigUint::from(999u64));
        assert!(!verify_round_settlement(
            &pc,
            &settlement,
            &[fake_cm, expected_cms[1].clone()]
        ));
    }
}
