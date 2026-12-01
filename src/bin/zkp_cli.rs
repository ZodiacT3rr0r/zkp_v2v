//! zkp_cli — Command-line interface for the V2V ZKP Privacy Layer.
//!
//! By default, proof-generating commands write JSON to stdout and stay silent on stderr
//! so callers (such as MATLAB `system()`) can parse stdout directly. Pass `--verbose`
//! for status messages on stderr.
//!
//! Subcommands:
//!   commit-consumer        — Consumer battery commitment + ZkpNN (+ optional witness output)
//!   commit-provider        — Provider energy/price commitment + ZkpNN + ZkpCm (+ optional witness output)
//!   prove-profit           — Homomorphically bound profit margin proof (Profit >= Margin)
//!   prove-sufficiency      — Standalone or cross-stage linked energy sufficiency proof
//!   prove-comparison       — Committed BN254 Groth16 comparison proof (Poseidon + context_id)
//!   prove-preference-order — Parallel Groth16 PreferenceListProof for Gale-Shapley rankings
//!   prove-sum              — ZkpSum homomorphic conservation sum proof
//!   verify                 — Verify any proof type (with optional policy thresholds or cross-stage links)
//!   audit                  — Inspect the hash-chained SQLite audit ledger
//!   verify-ledger          — Verify SHA-256 hash-chain integrity of the SQLite ledger
//!   merkle-root            — Compute the binary Merkle tree root over all audit entries
//!   merkle-proof           — Generate and verify an O(log N) Merkle inclusion proof for an entry
//!   simulate               — Run the 6-stage Shurrab et al. (2022) V2V ZKP simulation
//!   benchmark              — Run timed benchmarks for Sigma and Groth16 primitives

use std::io::Read;
use std::path::Path;
use std::process;
use std::time::Instant;

use clap::{Parser, Subcommand};
use num_bigint::BigUint;

use zkp_v2v::group::PedersenCommitment;
use zkp_v2v::ledger::{verify_merkle_proof, AuditLedger};
use zkp_v2v::privacy::{
    consumer_commit_with_witness, parse_cm, prove_profit_above_margin_at_pl,
    prove_sufficient_energy, prove_sufficient_energy_linked, provider_commit_with_witness,
    verify_consumer_commitment, verify_profit, verify_profit_with_margin,
    verify_provider_commitment, verify_provider_commitment_with_floor, verify_sufficiency,
    verify_sufficiency_linked, ConsumerProofPackage, ConsumerWitness, ProfitProof,
    ProviderProofPackage, ProviderWitness, SufficiencyProof, NN_BITS,
};
use zkp_v2v::proofs::{
    or_bit_prove, or_bit_verify, zkpcm_prove, zkpcm_verify, zkpnn_prove, zkpnn_verify,
    zkpsum_prove, zkpsum_verify, ZkpSumProof,
};
use zkp_v2v::snark::{
    random_salt, ComparisonProof, ComparisonRequest, PreferenceCandidate, PreferenceListProof,
    SnarkProver,
};
use zkp_v2v::v2v_sim::{run_full_zkp_simulation, ProviderAvailMode};

#[derive(Parser)]
#[command(name = "zkp_cli")]
#[command(about = "Privacy-preserving V2V energy sharing ZKP tool (Sigma + Groth16 + Merkle Ledger)")]
struct Cli {
    /// Path to the tamper-evident SQLite audit ledger
    #[arg(long, default_value = "zkp_audit.db")]
    db: String,

    /// Emit status logs on stderr (off by default to keep MATLAB system() JSON output clean)
    #[arg(long, default_value_t = false)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Commit a consumer's private battery state
    CommitConsumer {
        #[arg(long)]
        cid: u64,
        #[arg(long, allow_hyphen_values = true)]
        req: f64,
        #[arg(long, allow_hyphen_values = true)]
        soc: f64,
        #[arg(long, allow_hyphen_values = true)]
        cap: f64,
        /// Optional path to save vehicle-private blinding factors for cross-stage linked proofs
        #[arg(long)]
        witness_out: Option<String>,
    },

    /// Commit a provider's private energy and price
    CommitProvider {
        #[arg(long)]
        pid: u64,
        #[arg(long, allow_hyphen_values = true)]
        avail: f64,
        #[arg(long, allow_hyphen_values = true)]
        price: f64,
        #[arg(long, default_value = "8.0", allow_hyphen_values = true)]
        min_price: f64,
        /// Optional path to save vehicle-private blinding factors for cross-stage linked proofs
        #[arg(long)]
        witness_out: Option<String>,
    },

    /// Prove sufficient energy for a matched pair
    ProveSufficiency {
        #[arg(long)]
        pid: u64,
        #[arg(long)]
        cid: u64,
        #[arg(long, allow_hyphen_values = true)]
        avail: f64,
        #[arg(long, allow_hyphen_values = true)]
        req: f64,
        /// Optional provider witness JSON (from commit-provider --witness-out) for cross-stage linking
        #[arg(long)]
        provider_witness: Option<String>,
        /// Optional consumer witness JSON (from commit-consumer --witness-out) for cross-stage linking
        #[arg(long)]
        consumer_witness: Option<String>,
    },

    /// Prove provider profit meets or exceeds minimum margin
    ProveProfit {
        #[arg(long)]
        pid: u64,
        #[arg(long)]
        cid: u64,
        #[arg(long, default_value = "0")]
        pl_id: u64,
        #[arg(long, allow_hyphen_values = true)]
        profit: f64,
        #[arg(long, default_value = "30.0", allow_hyphen_values = true)]
        margin: f64,
    },

    /// Prove committed 64-bit utility preference via BN254 Groth16 zkSNARK
    ProveComparison {
        #[arg(long)]
        pid: u64,
        #[arg(long)]
        cid: u64,
        #[arg(long, default_value = "1")]
        round_id: u64,
        #[arg(long, default_value = "1")]
        pl_id: u64,
        #[arg(long, default_value = "provider")]
        role: String,
        #[arg(long)]
        utility_a: u64,
        #[arg(long)]
        utility_b: u64,
        /// Allow equality (utility_a >= utility_b) instead of strict >
        #[arg(long, default_value_t = false)]
        non_strict: bool,
        #[arg(long, default_value = "circuits/build")]
        circuit_dir: String,
    },

    /// Prove an entire Gale-Shapley preference list is honestly sorted via parallel Groth16
    ProvePreferenceOrder {
        #[arg(long, default_value = "1")]
        round_id: u64,
        #[arg(long, default_value = "1")]
        pl_id: u64,
        #[arg(long, default_value = "consumer")]
        role: String,
        #[arg(long)]
        actor_id: u64,
        /// Sort ascending (true for consumers minimizing cost; omit for providers maximizing profit)
        #[arg(long, default_value_t = false)]
        ascending: bool,
        /// Comma-separated `candidate_id:utility_u64` pairs in sorted order (e.g. "4:1200,2:1500,1:2400")
        #[arg(long)]
        candidates: String,
        #[arg(long, default_value = "circuits/build")]
        circuit_dir: String,
    },

    /// Prove homomorphic conservation sum over comma-separated integer values via ZkpSum
    ProveSum {
        #[arg(long, default_value = "coordinator")]
        actor: String,
        /// Comma-separated non-negative integer values (e.g. "100,250,150")
        #[arg(long)]
        values: String,
    },

    /// Verify a proof from JSON (reads from --file or stdin) and log outcome
    Verify {
        /// Proof type: consumer, provider, sufficiency, profit, comparison, preference, sum
        #[arg(long)]
        proof_type: String,
        /// JSON file path (omit to read from stdin)
        #[arg(long)]
        file: Option<String>,
        /// Circuit build directory (used for comparison / preference)
        #[arg(long, default_value = "circuits/build")]
        circuit_dir: String,
        /// Optional coordinator-enforced grid floor Po (used for --proof-type provider)
        #[arg(long)]
        min_price: Option<f64>,
        /// Optional coordinator-enforced minimum profit margin (used for --proof-type profit)
        #[arg(long)]
        margin: Option<f64>,
        /// Optional provider `cm_avail` decimal string (enables linked check for --proof-type sufficiency)
        #[arg(long)]
        cm_avail: Option<String>,
        /// Optional consumer `cm_req` decimal string (enables linked check for --proof-type sufficiency)
        #[arg(long)]
        cm_req: Option<String>,
    },

    /// Query the hash-chained audit ledger
    Audit {
        #[arg(long)]
        actor: Option<String>,
    },

    /// Verify SHA-256 hash-chain integrity of the SQLite audit ledger
    VerifyLedger,

    /// Compute the binary Merkle tree root over all audit entries
    MerkleRoot,

    /// Generate and verify an O(log N) Merkle inclusion proof for a specific entry ID
    MerkleProof {
        #[arg(long)]
        entry_id: i64,
    },

    /// Run the 6-stage privacy-preserving V2V simulation against Shurrab et al. (2022)
    Simulate {
        #[arg(long, default_value = "data")]
        data_dir: String,
        #[arg(long, default_value = "circuits/build")]
        circuit_dir: String,
        #[arg(long, default_value = "10")]
        consumers: usize,
        #[arg(long, default_value = "10")]
        providers: usize,
        /// Optional battery fraction (e.g. 0.5) to enforce physical capacity limits; omit for paper-sufficient mode
        #[arg(long)]
        avail_fraction: Option<f64>,
        /// Prove Groth16 PreferenceListProofs across all 25 parking lots (default proves PL 1 + all tie-breaks)
        #[arg(long, default_value_t = false)]
        all_pls: bool,
        /// Output full summary as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Run timed benchmarks across Sigma and Groth16 proof primitives
    Benchmark {
        #[arg(long, default_value = "circuits/build")]
        circuit_dir: String,
        #[arg(long, default_value = "5")]
        iters: usize,
    },
}

fn main() {
    let cli = Cli::parse();

    if let Err(e) = run(cli) {
        eprintln!("Error: {}", e);
        process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let pc = PedersenCommitment::new();
    let verbose = cli.verbose;

    match cli.command {
        Commands::CommitConsumer {
            cid,
            req,
            soc,
            cap,
            witness_out,
        } => {
            let (pkg, wit) = consumer_commit_with_witness(&pc, cid, req, soc, cap)?;
            if let Some(ref wpath) = witness_out {
                let wjson = serde_json::to_string_pretty(&wit)
                    .map_err(|e| format!("Witness JSON error: {}", e))?;
                std::fs::write(wpath, wjson)
                    .map_err(|e| format!("Failed to write witness {}: {}", wpath, e))?;
            }
            let json =
                serde_json::to_string_pretty(&pkg).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&pkg).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(&format!("consumer_{}", cid), "commit_consumer", &compact)?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::CommitProvider {
            pid,
            avail,
            price,
            min_price,
            witness_out,
        } => {
            let (pkg, wit) = provider_commit_with_witness(&pc, pid, avail, price, min_price)?;
            if let Some(ref wpath) = witness_out {
                let wjson = serde_json::to_string_pretty(&wit)
                    .map_err(|e| format!("Witness JSON error: {}", e))?;
                std::fs::write(wpath, wjson)
                    .map_err(|e| format!("Failed to write witness {}: {}", wpath, e))?;
            }
            let json =
                serde_json::to_string_pretty(&pkg).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&pkg).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(&format!("provider_{}", pid), "commit_provider", &compact)?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::ProveSufficiency {
            pid,
            cid,
            avail,
            req,
            provider_witness,
            consumer_witness,
        } => {
            let (proof, action) = match (provider_witness, consumer_witness) {
                (Some(pw_path), Some(cw_path)) => {
                    let pw_str = std::fs::read_to_string(&pw_path)
                        .map_err(|e| format!("Cannot read {}: {}", pw_path, e))?;
                    let cw_str = std::fs::read_to_string(&cw_path)
                        .map_err(|e| format!("Cannot read {}: {}", cw_path, e))?;
                    let pw: ProviderWitness = serde_json::from_str(&pw_str)
                        .map_err(|e| format!("ProviderWitness parse error: {}", e))?;
                    let cw: ConsumerWitness = serde_json::from_str(&cw_str)
                        .map_err(|e| format!("ConsumerWitness parse error: {}", e))?;
                    let r_avail = pw.r_avail_biguint()?;
                    let r_req = cw.r_req_biguint()?;
                    let pf = prove_sufficient_energy_linked(
                        &pc,
                        pid,
                        cid,
                        avail,
                        &r_avail,
                        req,
                        &r_req,
                    )
                    .ok_or_else(|| "Insufficient energy: avail < req".to_string())?;
                    (pf, "prove_sufficiency_linked")
                }
                (None, None) => {
                    let pf = prove_sufficient_energy(&pc, pid, cid, avail, req)
                        .ok_or_else(|| "Insufficient energy: avail < req".to_string())?;
                    (pf, "prove_sufficiency")
                }
                _ => {
                    return Err(
                        "Provide BOTH --provider-witness and --consumer-witness for linked mode, or neither for standalone mode".to_string()
                    );
                }
            };

            let json =
                serde_json::to_string_pretty(&proof).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&proof).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(&format!("provider_{}", pid), action, &compact)?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::ProveProfit {
            pid,
            cid,
            pl_id,
            profit,
            margin,
        } => {
            let proof = prove_profit_above_margin_at_pl(&pc, pid, cid, pl_id, profit, margin)
                .ok_or_else(|| "Profit below margin".to_string())?;
            let json =
                serde_json::to_string_pretty(&proof).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&proof).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(&format!("provider_{}", pid), "prove_profit", &compact)?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::ProveComparison {
            pid,
            cid,
            round_id,
            pl_id,
            role,
            utility_a,
            utility_b,
            non_strict,
            circuit_dir,
        } => {
            let prover = SnarkProver::new(Path::new(&circuit_dir))?;
            let actor_id = if role == "consumer" { cid } else { pid };
            let req = ComparisonRequest {
                round_id,
                pl_id,
                role: role.clone(),
                actor_id,
                cand_a: cid,
                cand_b: cid.wrapping_add(1),
                pid,
                cid,
                utility_a,
                salt_a: random_salt(),
                utility_b,
                salt_b: random_salt(),
                strict: !non_strict,
            };
            let proof = prover.prove_committed(&req)?;
            let json =
                serde_json::to_string_pretty(&proof).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&proof).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(&format!("{}_{}", role, actor_id), "prove_comparison", &compact)?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::ProvePreferenceOrder {
            round_id,
            pl_id,
            role,
            actor_id,
            ascending,
            candidates,
            circuit_dir,
        } => {
            let parsed: Result<Vec<PreferenceCandidate>, String> = candidates
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|pair| {
                    let mut parts = pair.split(':');
                    let id_s = parts
                        .next()
                        .ok_or_else(|| format!("Invalid candidate '{}', expected id:utility", pair))?;
                    let util_s = parts
                        .next()
                        .ok_or_else(|| format!("Invalid candidate '{}', expected id:utility", pair))?;
                    let cid: u64 = id_s
                        .trim()
                        .parse()
                        .map_err(|_| format!("Invalid candidate id '{}'", id_s))?;
                    let util: u64 = util_s
                        .trim()
                        .parse()
                        .map_err(|_| format!("Invalid utility '{}'", util_s))?;
                    Ok(PreferenceCandidate::new(cid, util))
                })
                .collect();
            let cands = parsed?;
            let prover = SnarkProver::new(Path::new(&circuit_dir))?;
            let proof = prover.prove_preference_order(
                round_id, pl_id, &role, actor_id, ascending, &cands,
            )?;
            let json =
                serde_json::to_string_pretty(&proof).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&proof).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(
                &format!("{}_{}", role, actor_id),
                "prove_preference_order",
                &compact,
            )?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::ProveSum { actor, values } => {
            let parsed_vals: Result<Vec<BigUint>, String> = values
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse::<u64>()
                        .map(BigUint::from)
                        .map_err(|_| format!("Invalid integer value '{}'", s))
                })
                .collect();
            let vals = parsed_vals?;
            let rs: Vec<BigUint> = vals.iter().map(|_| pc.rand_zq()).collect();
            let proof = zkpsum_prove(&pc, &vals, &rs)?;
            let json =
                serde_json::to_string_pretty(&proof).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);

            let ledger = AuditLedger::new(&cli.db)?;
            let compact =
                serde_json::to_string(&proof).map_err(|e| format!("JSON error: {}", e))?;
            ledger.log_proof(&actor, "prove_sum", &compact)?;
            if verbose {
                eprintln!("Logged to {}", cli.db);
            }
        }

        Commands::Verify {
            proof_type,
            file,
            circuit_dir,
            min_price,
            margin,
            cm_avail,
            cm_req,
        } => {
            let json_str = match file {
                Some(path) => std::fs::read_to_string(&path)
                    .map_err(|e| format!("Cannot read {}: {}", path, e))?,
                None => {
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("stdin error: {}", e))?;
                    buf
                }
            };

            let valid = match proof_type.as_str() {
                "consumer" => {
                    let pkg: ConsumerProofPackage = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    verify_consumer_commitment(&pc, &pkg)
                }
                "provider" => {
                    let pkg: ProviderProofPackage = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    match min_price {
                        Some(floor) => verify_provider_commitment_with_floor(&pc, &pkg, floor),
                        None => verify_provider_commitment(&pc, &pkg),
                    }
                }
                "sufficiency" => {
                    let proof: SufficiencyProof = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    match (cm_avail, cm_req) {
                        (Some(ca_s), Some(cr_s)) => {
                            let ca = parse_cm(&ca_s)
                                .ok_or_else(|| "Invalid --cm-avail decimal string".to_string())?;
                            let cr = parse_cm(&cr_s)
                                .ok_or_else(|| "Invalid --cm-req decimal string".to_string())?;
                            verify_sufficiency_linked(&pc, &proof, &ca, &cr)
                        }
                        (None, None) => verify_sufficiency(&pc, &proof),
                        _ => {
                            return Err(
                                "Provide BOTH --cm-avail and --cm-req for linked sufficiency verification".to_string()
                            );
                        }
                    }
                }
                "profit" => {
                    let proof: ProfitProof = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    match margin {
                        Some(m) => verify_profit_with_margin(&pc, &proof, m),
                        None => verify_profit(&pc, &proof),
                    }
                }
                "comparison" => {
                    let proof: ComparisonProof = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    let prover = SnarkProver::new(Path::new(&circuit_dir))?;
                    prover.verify_comparison(&proof)?
                }
                "preference" => {
                    let proof: PreferenceListProof = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    let prover = SnarkProver::new(Path::new(&circuit_dir))?;
                    prover.verify_preference_order(&proof)?
                }
                "sum" => {
                    let proof: ZkpSumProof = serde_json::from_str(&json_str)
                        .map_err(|e| format!("JSON parse error: {}", e))?;
                    zkpsum_verify(&pc, &proof)
                }
                other => {
                    return Err(format!(
                        "Unknown proof type '{}'. Expected: consumer, provider, sufficiency, profit, comparison, preference, sum",
                        other
                    ))
                }
            };

            let ledger = AuditLedger::new(&cli.db)?;
            let summary = format!(r#"{{"proof_type":"{}","valid":{}}}"#, proof_type, valid);
            ledger.log_proof("verifier", &format!("verify_{}", proof_type), &summary)?;

            if valid {
                println!("VALID");
            } else {
                println!("INVALID");
                process::exit(1);
            }
        }

        Commands::Audit { actor } => {
            let ledger = AuditLedger::new(&cli.db)?;
            let entries = match actor {
                Some(ref a) => ledger.get_proofs_by_actor(a)?,
                None => ledger.get_all_proofs()?,
            };

            if entries.is_empty() {
                println!("No audit entries found.");
            } else {
                println!(
                    "{:<5} {:<21} {:<15} {:<24} {:<14} {}",
                    "ID", "TIMESTAMP", "ACTOR", "ACTION", "HASH (PREFIX)", "PROOF (BYTES)"
                );
                println!("{}", "-".repeat(96));
                for e in &entries {
                    let prefix: String = e.entry_hash.chars().take(12).collect();
                    println!(
                        "{:<5} {:<21} {:<15} {:<24} {:<14} {} bytes",
                        e.id,
                        e.timestamp,
                        e.actor,
                        e.action,
                        prefix,
                        e.proof_json.len()
                    );
                }
                println!("\nTotal: {} entries", entries.len());
            }
        }

        Commands::VerifyLedger => {
            let ledger = AuditLedger::new(&cli.db)?;
            if ledger.verify_chain()? {
                println!("LEDGER_VALID");
            } else {
                println!("LEDGER_TAMPERED");
                process::exit(1);
            }
        }

        Commands::MerkleRoot => {
            let ledger = AuditLedger::new(&cli.db)?;
            let root = ledger.compute_merkle_root()?;
            println!("{}", root);
        }

        Commands::MerkleProof { entry_id } => {
            let ledger = AuditLedger::new(&cli.db)?;
            let proof = ledger.generate_merkle_proof(entry_id)?;
            if !verify_merkle_proof(&proof) {
                return Err("Generated Merkle proof failed self-verification".to_string());
            }
            let json =
                serde_json::to_string_pretty(&proof).map_err(|e| format!("JSON error: {}", e))?;
            println!("{}", json);
        }

        Commands::Simulate {
            data_dir,
            circuit_dir,
            consumers,
            providers,
            avail_fraction,
            all_pls,
            json,
        } => {
            let mode = match avail_fraction {
                Some(f) => ProviderAvailMode::BatteryFraction(f),
                None => ProviderAvailMode::PaperSufficient,
            };
            let summary = run_full_zkp_simulation(
                Path::new(&data_dir),
                Path::new(&circuit_dir),
                &cli.db,
                consumers,
                providers,
                mode,
                all_pls,
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary)
                        .map_err(|e| format!("JSON error: {}", e))?
                );
            } else {
                println!("=== V2V Energy Sharing — Full 6-Stage Hybrid ZKP Simulation ===");
                println!(
                    "Scenario: {} consumers, {} providers, {} PLs [{}]",
                    summary.num_consumers, summary.num_providers, summary.num_pls, summary.avail_mode
                );
                println!(
                    "Matching equivalence (Plaintext vs ZKP): {} ({}/{} matches identical)",
                    if summary.exact_equivalence { "EXACT (100%)" } else { "MISMATCH" },
                    summary.zkp_matches,
                    summary.plaintext_matches
                );
                println!("  Stage 2 Consumer packages verified : {}", summary.consumer_proofs_verified);
                println!("  Stage 3 Provider packages verified : {}", summary.provider_proofs_verified);
                println!("  Stage 4 Bound profit proofs        : {}", summary.profit_proofs_verified);
                println!(
                    "  Groth16 Preference lists / edges   : {} lists ({} edges) + {} tie-breaks",
                    summary.snark_pref_lists_verified,
                    summary.snark_edge_proofs_verified,
                    summary.snark_tiebreak_proofs_verified
                );
                println!(
                    "  Stage 5 Linked sufficiency         : {} passed, {} rejected (avail < req)",
                    summary.linked_sufficiency_passed, summary.linked_sufficiency_rejected
                );
                println!(
                    "  Stage 6 ZkpSum round settlement    : {} ({:.2} kWh total settled)",
                    if summary.settlement_zkpsum_verified { "VERIFIED" } else { "FAILED" },
                    summary.total_energy_settled_kwh
                );
                println!(
                    "  Audit Ledger ({} entries)          : chain={}, merkle_proof={}",
                    summary.ledger_entries,
                    if summary.ledger_chain_valid { "VALID" } else { "TAMPERED" },
                    if summary.merkle_sample_proof_valid { "VALID" } else { "INVALID" }
                );
                println!("  Merkle Root                        : {}", summary.merkle_root);
                println!(
                    "  Avg Satisfaction (Cons / Prov)     : {:.3} / {:.3}",
                    summary.avg_consumer_satisfaction, summary.avg_provider_satisfaction
                );
                println!("  Total End-to-End Runtime           : {:.1} ms", summary.total_elapsed_ms);
                println!("\nMatched Pairs:");
                println!(
                    "  {:<6} {:<6} {:<5} {:<10} {:<11} {:<11} {:<10}",
                    "C_ID", "P_ID", "PL", "Req(kWh)", "Cost(c)", "Profit(c)", "Suff.ZKP"
                );
                for m in &summary.matches {
                    println!(
                        "  {:<6} {:<6} {:<5} {:<10.2} {:<11.2} {:<11.2} {:<10}",
                        m.consumer_id,
                        m.provider_id,
                        m.pl_id,
                        m.req_kwh,
                        m.consumer_cost_cents,
                        m.provider_profit_cents,
                        if m.sufficiency_verified { "PASS" } else { "REJECTED" }
                    );
                }
            }
        }

        Commands::Benchmark { circuit_dir, iters } => {
            let n = iters.max(1);
            let snark = SnarkProver::new(Path::new(&circuit_dir))?;

            println!("| Proof Operation | Paradigm | JSON Size (bytes) | Avg Prove (ms) | Avg Verify (ms) |");
            println!("|---|---|---:|---:|---:|");

            // 1. ZkpCm
            let x = BigUint::from(30_000u64);
            let r = pc.rand_zq();
            let mut p_ms = 0.0;
            let mut v_ms = 0.0;
            let mut sz = 0usize;
            for _ in 0..n {
                let t = Instant::now();
                let pf = zkpcm_prove(&pc, &x, &r);
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                let t2 = Instant::now();
                assert!(zkpcm_verify(&pc, &pf));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `ZkpCm` (Commitment Opening) | Sigma (IKE Grp 2) | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 2. OrBit
            let (cm1, r1) = pc.commit_with_random(&BigUint::from(1u32));
            p_ms = 0.0;
            v_ms = 0.0;
            for _ in 0..n {
                let t = Instant::now();
                let pf = or_bit_prove(&pc, 1, &r1, &cm1)?;
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                let t2 = Instant::now();
                assert!(or_bit_verify(&pc, &cm1, &pf));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `OrBit` (Binary 0/1 OR-Proof) | Sigma (CDS OR) | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 3. ZkpNN (20-bit)
            p_ms = 0.0;
            v_ms = 0.0;
            for _ in 0..n {
                let t = Instant::now();
                let pf = zkpnn_prove(&pc, &x, &r, NN_BITS)?;
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                let t2 = Instant::now();
                assert!(zkpnn_verify(&pc, &pf));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `ZkpNN` (20-bit Range Proof) | Sigma (20x OrBit) | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 4. ZkpSum (10 values)
            let sum_vals: Vec<BigUint> = (1..=10u64).map(|i| BigUint::from(i * 5_000)).collect();
            let sum_rs: Vec<BigUint> = (0..10).map(|_| pc.rand_zq()).collect();
            p_ms = 0.0;
            v_ms = 0.0;
            for _ in 0..n {
                let t = Instant::now();
                let pf = zkpsum_prove(&pc, &sum_vals, &sum_rs)?;
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                let t2 = Instant::now();
                assert!(zkpsum_verify(&pc, &pf));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `ZkpSum` (10-EV Round Sum) | Sigma (Homomorphic) | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 5. ConsumerProofPackage
            p_ms = 0.0;
            v_ms = 0.0;
            let mut c_wit_opt = None;
            let mut c_cm_req_opt = None;
            for _ in 0..n {
                let t = Instant::now();
                let (pkg, wit) = consumer_commit_with_witness(&pc, 1, 30.0, 15.0, 75.0)?;
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pkg).unwrap().len();
                let t2 = Instant::now();
                assert!(verify_consumer_commitment(&pc, &pkg));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
                c_cm_req_opt = parse_cm(&pkg.cm_req);
                c_wit_opt = Some(wit);
            }
            println!(
                "| `ConsumerPackage` | 3x ZkpNN + Hom.Cap | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 6. ProviderProofPackage
            p_ms = 0.0;
            v_ms = 0.0;
            let mut p_wit_opt = None;
            let mut p_cm_avail_opt = None;
            for _ in 0..n {
                let t = Instant::now();
                let (pkg, wit) = provider_commit_with_witness(&pc, 10, 50.0, 15.0, 8.0)?;
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pkg).unwrap().len();
                let t2 = Instant::now();
                assert!(verify_provider_commitment_with_floor(&pc, &pkg, 8.0));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
                p_cm_avail_opt = parse_cm(&pkg.cm_avail);
                p_wit_opt = Some(wit);
            }
            println!(
                "| `ProviderPackage` | 2x ZkpNN + ZkpCm | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 7. ProfitProof
            p_ms = 0.0;
            v_ms = 0.0;
            for _ in 0..n {
                let t = Instant::now();
                let pf = prove_profit_above_margin_at_pl(&pc, 10, 1, 1, 85.0, 30.0).unwrap();
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                let t2 = Instant::now();
                assert!(verify_profit_with_margin(&pc, &pf, 30.0));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `ProfitProof` | ZkpNN + ZkpCm + Hom | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 8. Linked SufficiencyProof
            let c_wit = c_wit_opt.unwrap();
            let p_wit = p_wit_opt.unwrap();
            let r_req = c_wit.r_req_biguint()?;
            let r_avail = p_wit.r_avail_biguint()?;
            let cm_req = c_cm_req_opt.unwrap();
            let cm_avail = p_cm_avail_opt.unwrap();
            p_ms = 0.0;
            v_ms = 0.0;
            for _ in 0..n {
                let t = Instant::now();
                let pf = prove_sufficient_energy_linked(&pc, 10, 1, 50.0, &r_avail, 30.0, &r_req)
                    .unwrap();
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                let t2 = Instant::now();
                assert!(verify_sufficiency_linked(&pc, &pf, &cm_avail, &cm_req));
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `SufficiencyLinked` | Linked ZkpNN | {} | {:.2} | {:.2} |",
                sz, p_ms / n as f64, v_ms / n as f64
            );

            // 9. Groth16 Committed Comparison (single, warm WASM cache)
            // Warm up thread-local WASM cache once before timing
            let _ = snark.prove_comparison(10, 1, 1000, 800)?;
            p_ms = 0.0;
            v_ms = 0.0;
            let mut raw_proof_bytes = 0usize;
            for _ in 0..n {
                let t = Instant::now();
                let pf = snark.prove_comparison(10, 1, 1000, 800)?;
                p_ms += t.elapsed().as_secs_f64() * 1000.0;
                sz = serde_json::to_string(&pf).unwrap().len();
                raw_proof_bytes = pf.proof_hex.len() / 2;
                let t2 = Instant::now();
                assert!(snark.verify_comparison(&pf)?);
                v_ms += t2.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "| `Groth16 Comparison` (128 B proof) | Groth16 BN254 + Poseidon | {} ({} B raw) | {:.2} | {:.2} |",
                sz, raw_proof_bytes, p_ms / n as f64, v_ms / n as f64
            );

            // 10. Parallel Rayon Batch: 10-element PreferenceListProof (9 edges)
            let cands: Vec<PreferenceCandidate> = (0..10u64)
                .map(|i| PreferenceCandidate::new(i + 1, 1000 + i * 50))
                .collect();
            let t = Instant::now();
            let pref_pf = snark.prove_preference_order(1, 1, "consumer", 1, true, &cands)?;
            let batch_p = t.elapsed().as_secs_f64() * 1000.0;
            let batch_sz = serde_json::to_string(&pref_pf).unwrap().len();
            let t2 = Instant::now();
            assert!(snark.verify_preference_order(&pref_pf)?);
            let batch_v = t2.elapsed().as_secs_f64() * 1000.0;
            println!(
                "| `PreferenceListProof` (10 EVs / 9 edges, Rayon) | Parallel Groth16 | {} | {:.2} | {:.2} |",
                batch_sz, batch_p, batch_v
            );
        }
    }

    Ok(())
}
