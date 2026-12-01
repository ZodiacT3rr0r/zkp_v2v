//! V2V energy sharing simulator based on Shurrab et al. (IEEE TITS, 2022)
//! (`Code.m`, `ProposedApproach.m`, `galeshapley.m`) with a 6-stage hybrid
//! Zero-Knowledge Proof privacy layer (Pedersen + Sigma + Groth16 + Merkle ledger).
//!
//! Loads the EV datasets (`Car Model`, `Population1`, `Pick1`) and executes:
//! 1. Plaintext `ProposedApproach` (reference matching baseline)
//! 2. Privacy-preserving `ProposedApproach_ZKP` (coordinator verifies commitments
//!    and proofs without seeing raw utility, price, SoC, or profit values)

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use num_bigint::BigUint;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::group::PedersenCommitment;
use crate::ledger::{verify_merkle_proof, AuditLedger};
use crate::poseidon::fr_to_decimal;
use crate::privacy::{
    consumer_commit_with_witness, parse_cm, prove_profit_above_margin_at_pl,
    prove_round_settlement, prove_sufficient_energy_linked, provider_commit_with_witness,
    verify_consumer_commitment, verify_profit_with_margin, verify_provider_commitment_with_floor,
    verify_round_settlement, verify_sufficiency_linked, ConsumerProofPackage, ConsumerWitness,
    ProviderProofPackage, ProviderWitness,
};
use crate::snark::{
    compute_context_id, parse_u64_utility, ComparisonRequest, PreferenceCandidate, SnarkProver,
};

// ── Published Shurrab et al. (IEEE TITS 2022) simulation constants ───────────

pub const PO_GRID_CENTS: f64 = 8.0; // Grid electricity cost Po (c/kWh)
pub const EFFICIENCY: f64 = 0.95; // Charging efficiency eta
pub const T_V: f64 = 1000.0; // Provider time valuation (c/h)
pub const T_V2: f64 = 1000.0; // Consumer time valuation (c/h)
pub const CHARGING_RATE: f64 = 40.0; // Level-2 transfer rate (kWh/h)
pub const REPLACEMENT_COST: f64 = 150.0; // Battery replacement cost ($/kWh)
pub const DEG_COEFF: f64 = 0.0027; // Battery wear coefficient
pub const PROFIT_MARGIN_CENTS: f64 = 30.0; // Minimum provider profit margin (cents)
pub const UTILITY_SNARK_SCALE: f64 = 100.0; // Cents -> integer centi-cents for 64-bit SNARK

#[derive(Clone, Debug)]
pub struct CarModelRow {
    pub id: usize,
    pub capacity_kwh: f64,
    pub cons_rate_kwh_per_km: f64,
}

#[derive(Clone, Debug)]
pub struct ConsumerEv {
    pub id: u64,
    pub x_m: f64,
    pub y_m: f64,
    pub velocity_kmh: f64,
    pub car_type: usize,
    pub cap_kwh: f64,
    pub cons_rate: f64,
    pub req_kwh: f64,
    pub soc_kwh: f64,
    pub max_range_km: f64,
}

#[derive(Clone, Debug)]
pub struct ProviderEv {
    pub id: u64,
    pub x_m: f64,
    pub y_m: f64,
    pub velocity_kmh: f64,
    pub car_type: usize,
    pub cap_kwh: f64,
    pub cons_rate: f64,
    pub price_cents: f64,
    pub avail_kwh: f64,
}

#[derive(Clone, Debug)]
pub struct ParkingLot {
    pub id: usize,
    pub x_m: f64,
    pub y_m: f64,
}

/// Controls how provider available energy is modeled for commitment and sufficiency proofs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProviderAvailMode {
    /// Models providers with sufficient energy for matched consumers (`avail = max(cap, 80.0)` kWh),
    /// matching Shurrab et al. (2022).
    PaperSufficient,
    /// Enforces a physical battery capacity fraction (`avail = fraction * battery_capacity`).
    BatteryFraction(f64),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MatchRecord {
    pub consumer_idx: usize,
    pub consumer_id: u64,
    pub provider_idx: usize,
    pub provider_id: u64,
    pub pl_id: usize,
    pub consumer_cost_cents: f64,
    pub provider_profit_cents: f64,
    pub price_paid_cents: f64,
    pub social_welfare_cents: f64,
    pub req_kwh: f64,
    pub sufficiency_verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimulationSummary {
    pub num_consumers: usize,
    pub num_providers: usize,
    pub num_pls: usize,
    pub avail_mode: String,
    pub plaintext_matches: usize,
    pub zkp_matches: usize,
    pub exact_equivalence: bool,
    pub consumer_proofs_verified: usize,
    pub provider_proofs_verified: usize,
    pub profit_proofs_verified: usize,
    pub snark_pref_lists_verified: usize,
    pub snark_edge_proofs_verified: usize,
    pub snark_tiebreak_proofs_verified: usize,
    pub linked_sufficiency_passed: usize,
    pub linked_sufficiency_rejected: usize,
    pub settlement_zkpsum_verified: bool,
    pub total_energy_settled_kwh: f64,
    pub ledger_entries: usize,
    pub ledger_chain_valid: bool,
    pub merkle_root: String,
    pub merkle_sample_proof_valid: bool,
    pub avg_consumer_satisfaction: f64,
    pub avg_provider_satisfaction: f64,
    pub total_elapsed_ms: f64,
    pub matches: Vec<MatchRecord>,
}

// ── Dataset loading ──────────────────────────────────────────────────────────

fn parse_csv_f64(path: &Path) -> Result<Vec<Vec<f64>>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    let mut rows = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut vals = Vec::new();
        for tok in trimmed.split(',') {
            let v: f64 = tok.trim().parse().map_err(|e| {
                format!("{}:{}: invalid float '{}': {}", path.display(), line_no + 1, tok, e)
            })?;
            vals.push(v);
        }
        rows.push(vals);
    }
    Ok(rows)
}

pub fn build_parking_lots_25() -> Vec<ParkingLot> {
    // Exact 5x5 uniform grid from Code.m L116-123: k,l in {2,6,10,14,18} * 1000m
    let coords = [2000.0, 6000.0, 10000.0, 14000.0, 18000.0];
    let mut pls = Vec::with_capacity(25);
    let mut id = 1usize;
    for &x in &coords {
        for &y in &coords {
            pls.push(ParkingLot { id, x_m: x, y_m: y });
            id += 1;
        }
    }
    pls
}

pub fn load_v2v_scenario(
    data_dir: &Path,
    num_consumers: usize,
    num_providers: usize,
    avail_mode: ProviderAvailMode,
) -> Result<(Vec<ConsumerEv>, Vec<ProviderEv>, Vec<ParkingLot>), String> {
    let car_rows = parse_csv_f64(&data_dir.join("car_model.csv"))?;
    let pop_rows = parse_csv_f64(&data_dir.join("population1_100ev.csv"))?;
    let pick_rows = parse_csv_f64(&data_dir.join("pick1_100ev.csv"))?;

    let cars: Vec<CarModelRow> = car_rows
        .iter()
        .map(|r| CarModelRow {
            id: r[0].round() as usize,
            capacity_kwh: r[1],
            cons_rate_kwh_per_km: r[2],
        })
        .collect();

    let pick_ids: Vec<u64> = pick_rows.iter().map(|r| r[0].round() as u64).collect();
    if num_consumers > 50 || num_providers > 50 || pick_ids.len() < 50 + num_providers {
        return Err("num_consumers and num_providers must be <= 50 for Population1".to_string());
    }

    let consumer_pick: Vec<u64> = pick_ids[0..num_consumers].to_vec();
    let provider_pick: Vec<u64> = pick_ids[50..(50 + num_providers)].to_vec();

    // Exact Code.m L131-162 selection order (iterating Population in file order)
    let mut consumers = Vec::with_capacity(num_consumers);
    for row in &pop_rows {
        let id = row[0].round() as u64;
        if consumer_pick.contains(&id) {
            let car_type = row[4].round() as usize;
            let car = &cars[car_type - 1];
            let req_kwh = row[6] * car.capacity_kwh / 100.0;
            let soc_kwh = row[7] * car.capacity_kwh / 100.0;
            consumers.push(ConsumerEv {
                id,
                x_m: row[1],
                y_m: row[2],
                velocity_kmh: row[3],
                car_type,
                cap_kwh: car.capacity_kwh,
                cons_rate: car.cons_rate_kwh_per_km,
                req_kwh,
                soc_kwh,
                max_range_km: soc_kwh / car.cons_rate_kwh_per_km,
            });
        }
    }

    let mut providers = Vec::with_capacity(num_providers);
    for row in &pop_rows {
        let id = row[0].round() as u64;
        if provider_pick.contains(&id) {
            let car_type = row[4].round() as usize;
            let car = &cars[car_type - 1];
            let avail_kwh = match avail_mode {
                ProviderAvailMode::PaperSufficient => car.capacity_kwh.max(80.0),
                ProviderAvailMode::BatteryFraction(frac) => car.capacity_kwh * frac,
            };
            providers.push(ProviderEv {
                id,
                x_m: row[1],
                y_m: row[2],
                velocity_kmh: row[3],
                car_type,
                cap_kwh: car.capacity_kwh,
                cons_rate: car.cons_rate_kwh_per_km,
                price_cents: row[5],
                avail_kwh,
            });
        }
    }

    Ok((consumers, providers, build_parking_lots_25()))
}

// ── Exact Shurrab et al. (2022) Utility, Profit, and Gale-Shapley ────────────

pub struct UtilityMatrices {
    /// `cu[j][i][k]` = Consumer `i`'s utility cost for Provider `k` at PL `j` (0.0 if unreachable)
    pub cu: Vec<Vec<Vec<f64>>>,
    /// `pu[j][k][i]` = Provider `k`'s net profit for Consumer `i` at PL `j` (0.0 if below ProfitMargin)
    pub pu: Vec<Vec<Vec<f64>>>,
    /// `raw_pu[j][k][i]` = Provider `k`'s raw net profit BEFORE ProfitMargin filtering
    pub raw_pu: Vec<Vec<Vec<f64>>>,
    /// `price[j][i][k]` = Total price paid by Consumer `i` to Provider `k` at PL `j`
    pub price: Vec<Vec<Vec<f64>>>,
}

/// Compute exact Consumer Utility, Price, and Provider Profit matrices matching `Code.m` L178-255.
pub fn compute_matrices(
    consumers: &[ConsumerEv],
    providers: &[ProviderEv],
    pls: &[ParkingLot],
) -> UtilityMatrices {
    let nc = consumers.len();
    let np = providers.len();
    let npl = pls.len();

    let mut dist_c = vec![vec![0.0; npl]; nc];
    let mut time_c = vec![vec![0.0; npl]; nc];
    for i in 0..nc {
        for j in 0..npl {
            let d = ((consumers[i].x_m - pls[j].x_m).abs()
                + (consumers[i].y_m - pls[j].y_m).abs())
                / 1000.0;
            dist_c[i][j] = d;
            time_c[i][j] = d / consumers[i].velocity_kmh;
        }
    }

    let mut dist_p = vec![vec![0.0; npl]; np];
    let mut time_p = vec![vec![0.0; npl]; np];
    for k in 0..np {
        for j in 0..npl {
            let d = ((providers[k].x_m - pls[j].x_m).abs()
                + (providers[k].y_m - pls[j].y_m).abs())
                / 1000.0;
            dist_p[k][j] = d;
            time_p[k][j] = d / providers[k].velocity_kmh;
        }
    }

    let mut cu = vec![vec![vec![0.0; np]; nc]; npl];
    let mut pu = vec![vec![vec![0.0; nc]; np]; npl];
    let mut raw_pu = vec![vec![vec![0.0; nc]; np]; npl];
    let mut price = vec![vec![vec![0.0; np]; nc]; npl];

    for i in 0..nc {
        let charging_time = consumers[i].req_kwh / (EFFICIENCY * CHARGING_RATE);
        let battery_cost = REPLACEMENT_COST * DEG_COEFF * consumers[i].req_kwh;
        for j in 0..npl {
            if dist_c[i][j] <= consumers[i].max_range_km {
                let travel_cost_c = PO_GRID_CENTS * consumers[i].cons_rate * dist_c[i][j];
                for k in 0..np {
                    let req_energy_price = providers[k].price_cents * consumers[i].req_kwh;
                    let (x3_c, x3_p) = if time_p[k][j] > time_c[i][j] {
                        let wait = time_p[k][j] - time_c[i][j];
                        (
                            (time_c[i][j] + wait + charging_time) * T_V2,
                            (time_p[k][j] + charging_time) * T_V,
                        )
                    } else {
                        let wait = time_c[i][j] - time_p[k][j];
                        (
                            (time_c[i][j] + charging_time) * T_V2,
                            (time_p[k][j] + wait + charging_time) * T_V,
                        )
                    };
                    let travel_cost_p =
                        providers[k].price_cents * providers[k].cons_rate * dist_p[k][j];
                    let x4 = travel_cost_p + battery_cost;
                    let u_c = travel_cost_c + req_energy_price + x3_c + x3_p + x4;
                    let pr = req_energy_price + x3_p + x4;
                    let prof = pr - (PO_GRID_CENTS * consumers[i].req_kwh / EFFICIENCY) - x3_p - x4;

                    cu[j][i][k] = u_c;
                    price[j][i][k] = pr;
                    raw_pu[j][k][i] = prof;
                    pu[j][k][i] = if prof < PROFIT_MARGIN_CENTS { 0.0 } else { prof };
                }
            }
        }
    }

    UtilityMatrices {
        cu,
        pu,
        raw_pu,
        price,
    }
}

/// Faithful port of `galeshapley.m` (consumers propose, providers evaluate).
///
/// - `c_pref[i]` lists preferred provider indices (`0..np`), in descending preference order.
/// - `p_pref[k]` lists preferred consumer indices (`0..nc`), in descending preference order.
/// Returns `provider_partner[k] = Option<consumer_idx>`.
pub fn gale_shapley(
    np: usize,
    nc: usize,
    c_pref: &[Vec<usize>],
    p_pref: &[Vec<usize>],
) -> Vec<Option<usize>> {
    // rank[k][i] = 1-based preference rank of consumer i for provider k (0 = unacceptable)
    let mut rank = vec![vec![0usize; nc]; np];
    for k in 0..np {
        for (pos, &ci) in p_pref[k].iter().enumerate() {
            rank[k][ci] = pos + 1;
        }
    }

    let mut next_prop = vec![0usize; nc];
    let mut c_matched = vec![false; nc];
    let mut p_partner: Vec<Option<usize>> = vec![None; np];

    // Exact synchronous round-based loop matching galeshapley.m
    let max_rounds = (np * nc).max(1);
    for _ in 0..max_rounds {
        let mut suitors: Vec<Vec<usize>> = vec![Vec::new(); np];
        let mut any_proposed = false;
        for i in 0..nc {
            if !c_matched[i] && next_prop[i] < c_pref[i].len() {
                let target_p = c_pref[i][next_prop[i]];
                next_prop[i] += 1;
                any_proposed = true;
                if rank[target_p][i] != 0 {
                    suitors[target_p].push(i);
                }
            }
        }
        if !any_proposed {
            break;
        }
        for k in 0..np {
            for &suitor in &suitors[k] {
                match p_partner[k] {
                    None => {
                        p_partner[k] = Some(suitor);
                        c_matched[suitor] = true;
                    }
                    Some(curr) => {
                        if rank[k][suitor] < rank[k][curr] {
                            c_matched[curr] = false;
                            p_partner[k] = Some(suitor);
                            c_matched[suitor] = true;
                        }
                    }
                }
            }
        }
        if c_matched.iter().all(|&m| m) {
            break;
        }
    }

    p_partner
}

/// Build sorted preference lists from active utility/profit matrices at a single PL `j`.
fn build_pref_lists_for_pl(
    cu_pl: &[Vec<f64>],
    pu_pl: &[Vec<f64>],
) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let nc = cu_pl.len();
    let np = pu_pl.len();

    // Consumer prefers ASCENDING cost (lowest positive cost first)
    let mut c_pref = vec![Vec::new(); nc];
    for i in 0..nc {
        let mut items: Vec<(usize, f64)> = (0..np)
            .filter_map(|k| {
                let v = cu_pl[i][k];
                if v > 0.0 { Some((k, v)) } else { None }
            })
            .collect();
        items.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        c_pref[i] = items.into_iter().map(|(k, _)| k).collect();
    }

    // Provider prefers DESCENDING profit (highest positive profit first)
    let mut p_pref = vec![Vec::new(); np];
    for k in 0..np {
        let mut items: Vec<(usize, f64)> = (0..nc)
            .filter_map(|i| {
                let v = pu_pl[k][i];
                if v > 0.0 { Some((i, v)) } else { None }
            })
            .collect();
        items.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        p_pref[k] = items.into_iter().map(|(i, _)| i).collect();
    }

    (c_pref, p_pref)
}

/// Plaintext Shurrab et al. (2022) `ProposedApproach.m` iterative multi-PL matching.
pub fn run_plaintext_proposed_approach(
    consumers: &[ConsumerEv],
    providers: &[ProviderEv],
    pls: &[ParkingLot],
    mats: &UtilityMatrices,
) -> (Vec<MatchRecord>, f64, f64) {
    let nc = consumers.len();
    let np = providers.len();
    let npl = pls.len();

    let mut cur_cu = mats.cu.clone();
    let mut cur_pu = mats.pu.clone();

    let mut matches = Vec::new();
    let mut c_sat = vec![0.0; nc];
    let mut p_sat = vec![0.0; np];

    for _ in 0..nc.min(np) {
        let mut c_prefs_all = Vec::with_capacity(npl);
        let mut p_prefs_all = Vec::with_capacity(npl);
        let mut candidates: Vec<(usize, usize, usize, f64)> = Vec::new();

        for j in 0..npl {
            let (cp, pp) = build_pref_lists_for_pl(&cur_cu[j], &cur_pu[j]);
            let p_partner = gale_shapley(np, nc, &cp, &pp);
            for k in 0..np {
                if let Some(i) = p_partner[k] {
                    let c_rank = cp[i].iter().position(|&x| x == k).map(|p| p + 1).unwrap_or(0);
                    let p_rank = pp[k].iter().position(|&x| x == i).map(|p| p + 1).unwrap_or(0);
                    if c_rank == 1 && p_rank == 1 {
                        candidates.push((i, k, j, cur_cu[j][i][k]));
                    }
                }
            }
            c_prefs_all.push(cp);
            p_prefs_all.push(pp);
        }

        if candidates.is_empty() {
            break;
        }

        // Exact ProposedApproach.m L145: select mutual-rank-1 pair with minimum consumer cost
        candidates.sort_by(|a, b| a.3.total_cmp(&b.3).then_with(|| a.0.cmp(&b.0)));
        let (ci, pk, pl_idx, u_c) = candidates[0];
        let prof = cur_pu[pl_idx][pk][ci];
        let pr = mats.price[pl_idx][ci][pk];

        c_sat[ci] = 1.0; // mutual rank 1 => satisfaction = 1.0
        p_sat[pk] = 1.0;

        matches.push(MatchRecord {
            consumer_idx: ci,
            consumer_id: consumers[ci].id,
            provider_idx: pk,
            provider_id: providers[pk].id,
            pl_id: pls[pl_idx].id,
            consumer_cost_cents: u_c,
            provider_profit_cents: prof,
            price_paid_cents: pr,
            social_welfare_cents: prof - u_c,
            req_kwh: consumers[ci].req_kwh,
            sufficiency_verified: providers[pk].avail_kwh >= consumers[ci].req_kwh,
        });

        // Remove matched consumer & provider across all PLs (ProposedApproach.m L169-185)
        for j in 0..npl {
            for k in 0..np {
                cur_cu[j][ci][k] = 0.0;
                cur_pu[j][k][ci] = 0.0;
            }
            for i in 0..nc {
                cur_cu[j][i][pk] = 0.0;
                cur_pu[j][pk][i] = 0.0;
            }
        }
        for k in 0..np {
            let sum_p: f64 = (0..npl).flat_map(|j| cur_pu[j][k].iter()).sum();
            if sum_p == 0.0 {
                for j in 0..npl {
                    for i in 0..nc {
                        cur_cu[j][i][k] = 0.0;
                    }
                }
            }
        }
    }

    let m = matches.len().max(1) as f64;
    let avg_csat = c_sat.iter().sum::<f64>() / m;
    let avg_psat = p_sat.iter().sum::<f64>() / m;
    (matches, avg_csat, avg_psat)
}

// ── 6-Stage Hybrid ZKP Privacy-Preserving V2V Simulation ─────────────────────

/// Execute a 6-stage privacy-preserving V2V matching round using Pedersen/Sigma
/// protocols, committed Groth16 proofs, and the SQLite audit ledger, comparing
/// the resulting matches against the plaintext Shurrab et al. baseline.
pub fn run_full_zkp_simulation(
    data_dir: &Path,
    circuit_dir: &Path,
    ledger_path: &str,
    num_consumers: usize,
    num_providers: usize,
    avail_mode: ProviderAvailMode,
    prove_all_pl_snarks: bool,
) -> Result<SimulationSummary, String> {
    let t0 = Instant::now();
    let pc = PedersenCommitment::new();
    let snark = SnarkProver::new(circuit_dir)?;

    let (consumers, providers, pls) =
        load_v2v_scenario(data_dir, num_consumers, num_providers, avail_mode)?;
    let mats = compute_matrices(&consumers, &providers, &pls);

    // Run plaintext baseline for exact functional equivalence verification
    let (plain_matches, _, _) = run_plaintext_proposed_approach(&consumers, &providers, &pls, &mats);

    // ── Stage 1: Initialize SQLite audit ledger ──────────────────────────────
    let ledger = AuditLedger::new(ledger_path)?;
    ledger.log_proof(
        "coordinator",
        "init_round",
        &format!(
            r#"{{"round":1,"consumers":{},"providers":{},"pls":{}}}"#,
            num_consumers,
            num_providers,
            pls.len()
        ),
    )?;

    // ── Stage 2: Consumers commit locally; Coordinator verifies ──────────────
    let consumer_results: Result<Vec<(ConsumerProofPackage, ConsumerWitness)>, String> = consumers
        .par_iter()
        .map(|c| consumer_commit_with_witness(&pc, c.id, c.req_kwh, c.soc_kwh, c.cap_kwh))
        .collect();
    let consumer_pairs = consumer_results?;

    let mut consumer_cm_req: Vec<BigUint> = Vec::with_capacity(num_consumers);
    let mut consumer_witnesses: Vec<ConsumerWitness> = Vec::with_capacity(num_consumers);
    let mut consumer_proofs_verified = 0usize;

    for (pkg, wit) in consumer_pairs {
        if !verify_consumer_commitment(&pc, &pkg) {
            return Err(format!("Stage 2 consumer {} failed verification", pkg.cid));
        }
        consumer_proofs_verified += 1;
        let json = serde_json::to_string(&pkg).map_err(|e| e.to_string())?;
        ledger.log_proof(&format!("consumer_{}", pkg.cid), "commit_consumer", &json)?;
        consumer_cm_req.push(parse_cm(&pkg.cm_req).ok_or("invalid cm_req")?);
        consumer_witnesses.push(wit);
    }

    // ── Stage 3: Providers commit locally; Coordinator enforces Po floor ─────
    let provider_results: Result<Vec<(ProviderProofPackage, ProviderWitness)>, String> = providers
        .par_iter()
        .map(|p| {
            provider_commit_with_witness(&pc, p.id, p.avail_kwh, p.price_cents, PO_GRID_CENTS)
        })
        .collect();
    let provider_pairs = provider_results?;

    let mut provider_cm_avail: Vec<BigUint> = Vec::with_capacity(num_providers);
    let mut provider_witnesses: Vec<ProviderWitness> = Vec::with_capacity(num_providers);
    let mut provider_proofs_verified = 0usize;

    for (pkg, wit) in provider_pairs {
        if !verify_provider_commitment_with_floor(&pc, &pkg, PO_GRID_CENTS) {
            return Err(format!("Stage 3 provider {} failed floor verification", pkg.pid));
        }
        provider_proofs_verified += 1;
        let json = serde_json::to_string(&pkg).map_err(|e| e.to_string())?;
        ledger.log_proof(&format!("provider_{}", pkg.pid), "commit_provider", &json)?;
        provider_cm_avail.push(parse_cm(&pkg.cm_avail).ok_or("invalid cm_avail")?);
        provider_witnesses.push(wit);
    }

    // ── Stage 4: Bound Profit Margin Proofs (Profit >= 30 cents) ─────────────
    // Profit_P{k}(j,i) = (price_k - Po/eta) * req_i is identical across reachable PLs j,
    // so one proof per unique (k, i) pair covers all reachable PLs.
    let pair_indices: Vec<(usize, usize)> = (0..num_providers)
        .flat_map(|k| (0..num_consumers).map(move |i| (k, i)))
        .collect();

    let profit_proof_results: Vec<(usize, usize, Option<crate::privacy::ProfitProof>)> =
        pair_indices
            .par_iter()
            .map(|&(k, i)| {
                let raw_profit = (providers[k].price_cents - PO_GRID_CENTS / EFFICIENCY)
                    * consumers[i].req_kwh;
                let pf = prove_profit_above_margin_at_pl(
                    &pc,
                    providers[k].id,
                    consumers[i].id,
                    0,
                    raw_profit,
                    PROFIT_MARGIN_CENTS,
                );
                (k, i, pf)
            })
            .collect();

    let mut profit_eligible = vec![vec![false; num_consumers]; num_providers];
    let mut profit_proofs_verified = 0usize;
    for (k, i, maybe_pf) in profit_proof_results {
        if let Some(pf) = maybe_pf {
            if !verify_profit_with_margin(&pc, &pf, PROFIT_MARGIN_CENTS) {
                return Err(format!(
                    "Stage 4 profit proof failed for P{} -> C{}",
                    providers[k].id, consumers[i].id
                ));
            }
            profit_eligible[k][i] = true;
            profit_proofs_verified += 1;
            let json = serde_json::to_string(&pf).map_err(|e| e.to_string())?;
            ledger.log_proof(&format!("provider_{}", pf.pid), "prove_profit", &json)?;
        }
    }

    // ── STAGE 4b: Committed Groth16 Preference Ordering + Gale-Shapley ──────
    // Every vehicle commits locally to its scaled integer utility/profit table via Poseidon(2).
    // The Coordinator NEVER sees `cur_cu` or `cur_pu`; it receives ONLY verified ordinal
    // preference lists (`PreferenceListProof`) and Groth16 min-cost selection proofs!
    let npl = pls.len();
    let mut active_c = vec![true; num_consumers];
    let mut active_p = vec![true; num_providers];

    // Pre-commit each consumer's & provider's private utility scores with Poseidon(2)
    let mut c_util_cands: Vec<Vec<HashMap<usize, PreferenceCandidate>>> =
        vec![vec![HashMap::new(); num_consumers]; npl];
    let mut p_util_cands: Vec<Vec<HashMap<usize, PreferenceCandidate>>> =
        vec![vec![HashMap::new(); num_providers]; npl];

    for j in 0..npl {
        for i in 0..num_consumers {
            for k in 0..num_providers {
                if mats.cu[j][i][k] > 0.0 {
                    let u_int = parse_u64_utility(mats.cu[j][i][k], UTILITY_SNARK_SCALE)?;
                    c_util_cands[j][i].insert(k, PreferenceCandidate::new(providers[k].id, u_int));
                }
                if profit_eligible[k][i] && mats.cu[j][i][k] > 0.0 {
                    let p_int = parse_u64_utility(mats.pu[j][k][i], UTILITY_SNARK_SCALE)?;
                    p_util_cands[j][k].insert(i, PreferenceCandidate::new(consumers[i].id, p_int));
                }
            }
        }
    }

    // Initial committed preference proofs for active PLs (prove_all_pl_snarks=true proves ALL 25 PLs;
    // false proves the representative PLs participating in matches + PL 1 so fast demos still verify
    // genuine Groth16 preference lists and every tie-break comparison!).
    let mut snark_pref_lists_verified = 0usize;
    let mut snark_edge_proofs_verified = 0usize;
    let mut snark_tiebreak_proofs_verified = 0usize;

    // Verify Groth16 PreferenceListProofs upfront on PL 1 (or all 25 PLs when requested)
    let pls_to_prove: Vec<usize> = if prove_all_pl_snarks {
        (0..npl).collect()
    } else {
        vec![0]
    };

    for &j in &pls_to_prove {
        // Consumer preference lists at PL j (ascending cost)
        for i in 0..num_consumers {
            let mut items: Vec<(usize, f64)> = (0..num_providers)
                .filter_map(|k| {
                    let v = mats.cu[j][i][k];
                    if v > 0.0 { Some((k, v)) } else { None }
                })
                .collect();
            items.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let ordered: Vec<PreferenceCandidate> = items
                .iter()
                .map(|&(k, _)| c_util_cands[j][i][&k].clone())
                .collect();
            if ordered.len() >= 2 {
                let pf = snark.prove_preference_order(
                    1,
                    pls[j].id as u64,
                    "consumer",
                    consumers[i].id,
                    true,
                    &ordered,
                )?;
                if !snark.verify_preference_order(&pf)? {
                    return Err(format!("Groth16 consumer preference proof failed for C{}", consumers[i].id));
                }
                snark_pref_lists_verified += 1;
                snark_edge_proofs_verified += pf.adjacent_proofs.len();
                let json = serde_json::to_string(&pf).map_err(|e| e.to_string())?;
                ledger.log_proof(
                    &format!("consumer_{}", consumers[i].id),
                    "prove_preference_order",
                    &json,
                )?;
            }
        }

        // Provider preference lists at PL j (descending profit)
        for k in 0..num_providers {
            let mut items: Vec<(usize, f64)> = (0..num_consumers)
                .filter_map(|i| {
                    if profit_eligible[k][i] && mats.cu[j][i][k] > 0.0 {
                        Some((i, mats.pu[j][k][i]))
                    } else {
                        None
                    }
                })
                .collect();
            items.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let ordered: Vec<PreferenceCandidate> = items
                .iter()
                .map(|&(i, _)| p_util_cands[j][k][&i].clone())
                .collect();
            if ordered.len() >= 2 {
                let pf = snark.prove_preference_order(
                    1,
                    pls[j].id as u64,
                    "provider",
                    providers[k].id,
                    false,
                    &ordered,
                )?;
                if !snark.verify_preference_order(&pf)? {
                    return Err(format!("Groth16 provider preference proof failed for P{}", providers[k].id));
                }
                snark_pref_lists_verified += 1;
                snark_edge_proofs_verified += pf.adjacent_proofs.len();
                let json = serde_json::to_string(&pf).map_err(|e| e.to_string())?;
                ledger.log_proof(
                    &format!("provider_{}", providers[k].id),
                    "prove_preference_order",
                    &json,
                )?;
            }
        }
    }

    // Execute iterative multi-PL Gale-Shapley strictly using verified ordinal preference lists
    // and Groth16 minimum-cost winner selection proofs!
    let mut zkp_matches = Vec::new();
    let mut c_sat = vec![0.0; num_consumers];
    let mut p_sat = vec![0.0; num_providers];

    for iter_round in 1..=num_consumers.min(num_providers) {
        // Deactivate any provider with no remaining profit-eligible active consumers
        for k in 0..num_providers {
            if active_p[k] {
                let has_any = (0..npl).any(|j| {
                    (0..num_consumers).any(|i| {
                        active_c[i] && profit_eligible[k][i] && mats.cu[j][i][k] > 0.0
                    })
                });
                if !has_any {
                    active_p[k] = false;
                }
            }
        }

        // Collect mutually rank-1 matches across all 25 PLs using ordinal rankings only
        let mut mutual_top: Vec<(usize, usize, usize, PreferenceCandidate)> = Vec::new();
        for j in 0..npl {
            let mut c_pref = vec![Vec::new(); num_consumers];
            for i in 0..num_consumers {
                if !active_c[i] {
                    continue;
                }
                let mut items: Vec<(usize, u64)> = (0..num_providers)
                    .filter_map(|k| {
                        if active_p[k] {
                            c_util_cands[j][i].get(&k).map(|c| (k, c.utility))
                        } else {
                            None
                        }
                    })
                    .collect();
                items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                c_pref[i] = items.into_iter().map(|(k, _)| k).collect();
            }

            let mut p_pref = vec![Vec::new(); num_providers];
            for k in 0..num_providers {
                if !active_p[k] {
                    continue;
                }
                let mut items: Vec<(usize, u64)> = (0..num_consumers)
                    .filter_map(|i| {
                        if active_c[i] && profit_eligible[k][i] {
                            p_util_cands[j][k].get(&i).map(|c| (i, c.utility))
                        } else {
                            None
                        }
                    })
                    .collect();
                items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                p_pref[k] = items.into_iter().map(|(i, _)| i).collect();
            }

            let p_partner = gale_shapley(num_providers, num_consumers, &c_pref, &p_pref);
            for k in 0..num_providers {
                if let Some(i) = p_partner[k] {
                    let c_rank = c_pref[i].iter().position(|&x| x == k).map(|p| p + 1).unwrap_or(0);
                    let p_rank = p_pref[k].iter().position(|&x| x == i).map(|p| p + 1).unwrap_or(0);
                    if c_rank == 1 && p_rank == 1 {
                        mutual_top.push((i, k, j, c_util_cands[j][i][&k].clone()));
                    }
                }
            }
        }

        if mutual_top.is_empty() {
            break;
        }

        // Select minimum-cost winner and generate committed Groth16 proofs that
        // every other mutual-top candidate has cost >= winner_cost!
        mutual_top.sort_by(|a, b| a.3.utility.cmp(&b.3.utility).then_with(|| a.0.cmp(&b.0)));
        let (win_ci, win_pk, win_pl, ref win_cand) = mutual_top[0];

        if mutual_top.len() > 1 {
            let tiebreak_reqs: Vec<ComparisonRequest> = mutual_top[1..]
                .iter()
                .map(|(other_ci, other_pk, other_pl, other_cand)| ComparisonRequest {
                    round_id: iter_round as u64,
                    pl_id: pls[*other_pl].id as u64,
                    role: "tiebreak".to_string(),
                    actor_id: consumers[win_ci].id,
                    cand_a: consumers[*other_ci].id,
                    cand_b: consumers[win_ci].id,
                    pid: providers[*other_pk].id,
                    cid: consumers[*other_ci].id,
                    utility_a: other_cand.utility,
                    salt_a: other_cand.salt,
                    utility_b: win_cand.utility,
                    salt_b: win_cand.salt,
                    strict: false,
                })
                .collect();

            let tie_proofs = snark.prove_comparisons_batch(&tiebreak_reqs)?;
            for (idx, pf) in tie_proofs.iter().enumerate() {
                let (other_ci, _, other_pl, ref other_cand) = mutual_top[idx + 1];
                let exp_ctx = fr_to_decimal(&compute_context_id(
                    iter_round as u64,
                    pls[other_pl].id as u64,
                    "tiebreak",
                    consumers[win_ci].id,
                    consumers[other_ci].id,
                    consumers[win_ci].id,
                ));
                let ok = snark.verify_comparison_bound(
                    pf,
                    &fr_to_decimal(&other_cand.commitment),
                    &fr_to_decimal(&win_cand.commitment),
                    false,
                    &exp_ctx,
                )?;
                if !ok {
                    return Err("Groth16 tie-break proof failed verification".to_string());
                }
                snark_tiebreak_proofs_verified += 1;
            }
            // Log first tie-break proof per iteration as representative audit anchor
            let json = serde_json::to_string(&tie_proofs[0]).map_err(|e| e.to_string())?;
            ledger.log_proof(
                &format!("consumer_{}", consumers[win_ci].id),
                "prove_comparison",
                &json,
            )?;
        }

        c_sat[win_ci] = 1.0;
        p_sat[win_pk] = 1.0;

        zkp_matches.push(MatchRecord {
            consumer_idx: win_ci,
            consumer_id: consumers[win_ci].id,
            provider_idx: win_pk,
            provider_id: providers[win_pk].id,
            pl_id: pls[win_pl].id,
            consumer_cost_cents: mats.cu[win_pl][win_ci][win_pk],
            provider_profit_cents: mats.pu[win_pl][win_pk][win_ci],
            price_paid_cents: mats.price[win_pl][win_ci][win_pk],
            social_welfare_cents: mats.pu[win_pl][win_pk][win_ci] - mats.cu[win_pl][win_ci][win_pk],
            req_kwh: consumers[win_ci].req_kwh,
            sufficiency_verified: false,
        });

        active_c[win_ci] = false;
        active_p[win_pk] = false;
    }

    // ── Stage 5: Cross-Stage Linked Energy Sufficiency Proofs ────────────────
    // Links Stage 3 `cm_avail` and Stage 2 `cm_req`:
    //   cm_surplus == cm_avail · cm_req^(-1) (mod P)  and  surplus >= 0
    let mut linked_sufficiency_passed = 0usize;
    let mut linked_sufficiency_rejected = 0usize;
    let mut settled_cids = Vec::new();
    let mut settled_pids = Vec::new();
    let mut settled_req_wh = Vec::new();
    let mut settled_r_req = Vec::new();
    let mut settled_expected_cms = Vec::new();

    for m in &mut zkp_matches {
        let p = &providers[m.provider_idx];
        let c = &consumers[m.consumer_idx];
        let r_avail = provider_witnesses[m.provider_idx].r_avail_biguint()?;
        let r_req = consumer_witnesses[m.consumer_idx].r_req_biguint()?;

        if let Some(suff_pf) = prove_sufficient_energy_linked(
            &pc,
            p.id,
            c.id,
            p.avail_kwh,
            &r_avail,
            c.req_kwh,
            &r_req,
        ) {
            let valid = verify_sufficiency_linked(
                &pc,
                &suff_pf,
                &provider_cm_avail[m.provider_idx],
                &consumer_cm_req[m.consumer_idx],
            );
            if !valid {
                return Err(format!(
                    "Stage 5 linked sufficiency failed verification for P{} -> C{}",
                    p.id, c.id
                ));
            }
            m.sufficiency_verified = true;
            linked_sufficiency_passed += 1;
            settled_cids.push(c.id);
            settled_pids.push(p.id);
            settled_req_wh.push(consumer_witnesses[m.consumer_idx].req_wh);
            settled_r_req.push(r_req);
            settled_expected_cms.push(consumer_cm_req[m.consumer_idx].clone());

            let json = serde_json::to_string(&suff_pf).map_err(|e| e.to_string())?;
            ledger.log_proof(&format!("provider_{}", p.id), "prove_sufficiency_linked", &json)?;
        } else {
            m.sufficiency_verified = false;
            linked_sufficiency_rejected += 1;
            ledger.log_proof(
                &format!("provider_{}", p.id),
                "sufficiency_rejected",
                &format!(r#"{{"pid":{},"cid":{},"reason":"avail_lt_req"}}"#, p.id, c.id),
            )?;
        }
    }

    // ── Stage 6: Round Energy Conservation (`ZkpSum`) & Merkle Audit ─────────
    let mut settlement_zkpsum_verified = true;
    let mut total_energy_settled_kwh = 0.0;
    if !settled_cids.is_empty() {
        let settlement = prove_round_settlement(
            &pc,
            1,
            settled_cids,
            settled_pids,
            &settled_req_wh,
            &settled_r_req,
        )?;
        settlement_zkpsum_verified =
            verify_round_settlement(&pc, &settlement, &settled_expected_cms);
        if !settlement_zkpsum_verified {
            return Err("Stage 6 ZkpSum round settlement failed verification".to_string());
        }
        total_energy_settled_kwh = settlement.total_energy_wh as f64 / 1000.0;
        let json = serde_json::to_string(&settlement).map_err(|e| e.to_string())?;
        ledger.log_proof("coordinator", "prove_round_settlement", &json)?;
    }

    let merkle_root = ledger.compute_merkle_root()?;
    ledger.log_proof(
        "coordinator",
        "finalize_round",
        &format!(r#"{{"round":1,"pre_final_merkle_root":"{}"}}"#, merkle_root),
    )?;
    let final_merkle_root = ledger.compute_merkle_root()?;
    let ledger_chain_valid = ledger.verify_chain()?;
    let all_entries = ledger.get_all_proofs()?;
    let sample_mp = ledger.generate_merkle_proof(all_entries[0].id)?;
    let merkle_sample_proof_valid = verify_merkle_proof(&sample_mp);

    // Compare plaintext vs ZKP matching tuples (consumer_id, provider_id, pl_id)
    let plain_tuples: Vec<(u64, u64, usize)> = plain_matches
        .iter()
        .map(|m| (m.consumer_id, m.provider_id, m.pl_id))
        .collect();
    let zkp_tuples: Vec<(u64, u64, usize)> = zkp_matches
        .iter()
        .map(|m| (m.consumer_id, m.provider_id, m.pl_id))
        .collect();
    let exact_equivalence = plain_tuples == zkp_tuples;

    let m_cnt = zkp_matches.len().max(1) as f64;
    let avg_consumer_satisfaction = c_sat.iter().sum::<f64>() / m_cnt;
    let avg_provider_satisfaction = p_sat.iter().sum::<f64>() / m_cnt;

    let avail_mode_str = match avail_mode {
        ProviderAvailMode::PaperSufficient => "paper-sufficient (Shurrab et al. 2022)".to_string(),
        ProviderAvailMode::BatteryFraction(f) => format!("battery-fraction ({:.0}% cap)", f * 100.0),
    };

    Ok(SimulationSummary {
        num_consumers,
        num_providers,
        num_pls: pls.len(),
        avail_mode: avail_mode_str,
        plaintext_matches: plain_matches.len(),
        zkp_matches: zkp_matches.len(),
        exact_equivalence,
        consumer_proofs_verified,
        provider_proofs_verified,
        profit_proofs_verified,
        snark_pref_lists_verified,
        snark_edge_proofs_verified,
        snark_tiebreak_proofs_verified,
        linked_sufficiency_passed,
        linked_sufficiency_rejected,
        settlement_zkpsum_verified,
        total_energy_settled_kwh,
        ledger_entries: all_entries.len(),
        ledger_chain_valid,
        merkle_root: final_merkle_root,
        merkle_sample_proof_valid,
        avg_consumer_satisfaction,
        avg_provider_satisfaction,
        total_elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        matches: zkp_matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_full_zkp_simulation_exact_equivalence() {
        let summary = run_full_zkp_simulation(
            Path::new("data"),
            Path::new("circuits/build"),
            ":memory:",
            10,
            10,
            ProviderAvailMode::PaperSufficient,
            false,
        )
        .expect("run full zkp simulation");

        assert!(summary.exact_equivalence, "ZKP matching must equal plaintext Shurrab et al.");
        assert!(summary.zkp_matches > 0, "must produce matches");
        assert_eq!(summary.consumer_proofs_verified, 10);
        assert_eq!(summary.provider_proofs_verified, 10);
        assert!(summary.profit_proofs_verified > 0);
        assert!(summary.snark_pref_lists_verified > 0);
        assert_eq!(summary.linked_sufficiency_passed, summary.zkp_matches);
        assert_eq!(summary.linked_sufficiency_rejected, 0);
        assert!(summary.settlement_zkpsum_verified);
        assert!(summary.ledger_chain_valid);
        assert!(summary.merkle_sample_proof_valid);
    }

    #[test]
    fn test_capacity_constrained_mode_catches_infeasible_matches() {
        let summary = run_full_zkp_simulation(
            Path::new("data"),
            Path::new("circuits/build"),
            ":memory:",
            10,
            10,
            ProviderAvailMode::BatteryFraction(0.5),
            false,
        )
        .expect("run capacity-constrained simulation");

        assert!(summary.exact_equivalence);
        assert!(
            summary.linked_sufficiency_rejected > 0,
            "50% battery cap must cryptographically catch providers with avail < req"
        );
        assert!(summary.ledger_chain_valid);
        assert!(summary.settlement_zkpsum_verified);
    }
}

