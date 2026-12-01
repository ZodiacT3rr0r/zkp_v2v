# zkp_v2v

📄 **[Project Report](https://drive.google.com/file/d/1lYkKiEHiWKHmddE38YAt9aOG1eKRrIaN/view?usp=drive_link)**

## Overview
`zkp_v2v` is a Zero-Knowledge Proof (ZKP) privacy layer and simulation engine for Vehicle-to-Vehicle (V2V) energy sharing, built for the stable matching model proposed by **Shurrab et al. (IEEE TITS, 2022)**: *"A Stable Matching Game for V2V Energy Sharing–A User Satisfaction Framework."*

Rather than disclosing battery State of Charge (SoC), required charge, asking prices, profit margins, and utility matrices in plaintext to a central coordinator, EVs prove eligibility, pricing bounds, preference ordering, energy sufficiency, and round conservation in zero knowledge while maintaining exact matching equivalence with multi-parking-lot Gale-Shapley.

## Core Architecture
- **Pedersen Commitments & Sigma Protocols** (`src/group.rs`, `src/fiat_shamir.rs`, `src/proofs.rs`, `src/privacy.rs`):
  - RFC 2409 IKE Group 2 safe prime (`P = 2Q + 1`) with hash-to-subgroup generator `H = u^2 mod P` (unknown `log_G(H)`).
  - Domain-separated, length-prefixed SHA-256 Fiat-Shamir transcripts binding `(G, H)` and protocol tags.
  - Five non-interactive Sigma proofs: `ZkpCm` (opening), `ZkpEq` (commitment equality), `OrBit` (0/1 OR-proof), `ZkpNN` (20-bit range proof), and `ZkpSum` (homomorphic conservation sum).
  - Cross-stage homomorphic invariants:
    - **Consumer commitment:** `cm_req · cm_soc · cm_headroom == cm_cap (mod P)` enforcing `req + soc <= cap`.
    - **Provider commitment:** `cm_above_min · G^(Po) == cm_price (mod P)` against coordinator-enforced grid floor `Po`.
    - **Profit margin proof:** `cm_excess · G^(margin) == cm_profit (mod P)` against coordinator-enforced `ProfitMargin`.
    - **Linked sufficiency:** `cm_surplus == cm_avail · cm_req^(-1) (mod P)` bound to registered consumer and provider commitments.
    - **Round settlement:** `ZkpSum` bound to matched consumers' registered `cm_req` commitments.
- **Committed Groth16 zkSNARKs** (`circuits/comparison.circom`, `src/poseidon.rs`, `src/snark.rs`):
  - Circom `CommittedUtilityComparison(64)` circuit (682 non-linear constraints) over BN254.
  - Enforces 64-bit `Num2Bits(64)` bounds, `Poseidon(2)` commitment openings (`cm_a`, `cm_b`), strict/non-strict comparisons (`a > b` / `a >= b`), and anti-replay `context_id` anchoring.
  - Pure-Rust BN254 `Poseidon(2)` (`src/poseidon.rs`) matching `circomlib`.
  - Parallel `rayon` `PreferenceListProof` proving an entire Gale-Shapley preference list is sorted via `m - 1` chained Groth16 proofs.
- **Tamper-Evident SQLite Audit Ledger** (`src/ledger.rs`):
  - Transaction-serialized (`BEGIN IMMEDIATE`) SHA-256 hash chain (`verify_chain`) plus a domain-separated binary Merkle tree (`compute_merkle_root`, `generate_merkle_proof`, `verify_merkle_proof`).
- **Simulation & MATLAB Integration** (`src/v2v_sim.rs`, `data/`, `matlab/`):
  - Native Rust V2V simulator (`zkp_cli simulate`) loading the Shurrab et al. EV datasets (`data/*.csv`) and running all 6 ZKP stages alongside the plaintext baseline.
  - MATLAB bridge and integration scripts in `matlab/` (`zkp_interface.m`, `Code_ZKP.m`, `ProposedApproach_ZKP.m`).

## Prerequisites
- **Rust**: `1.70+`
- **Circom**: `2.1.0+`
- **Node.js / npm** + **snarkjs** (`npm install -g snarkjs`): for the one-time Groth16 trusted setup
- **MATLAB**: R2021a+ (optional; only needed if running the scripts in `matlab/`)

## Build & Setup

```bash
# 1. Install circomlib and run the one-time Groth16 trusted setup
npm install
bash setup/trusted_setup.sh

# 2. Build the release binary
cargo build --release

# 3. Run the full test suite (unit, proptest, Poseidon, Groth16, Merkle ledger, simulation)
cargo test --release
```

## CLI Usage

```bash
CLI=./target/release/zkp_cli

# Stage 2: Consumer commits locally (saving private witness) and coordinator verifies
$CLI commit-consumer --cid 1 --req 30.0 --soc 15.0 --cap 75.0 --witness-out /tmp/c1_wit.json > /tmp/c1.json
$CLI verify --proof-type consumer --file /tmp/c1.json

# Stage 3: Provider commits locally and coordinator enforces grid floor Po = 8.0
$CLI commit-provider --pid 10 --avail 50.0 --price 15.0 --min-price 8.0 --witness-out /tmp/p10_wit.json > /tmp/p10.json
$CLI verify --proof-type provider --file /tmp/p10.json --min-price 8.0

# Stage 4: Bound profit margin proof enforced against Margin = 30.0
$CLI prove-profit --pid 10 --cid 1 --pl-id 5 --profit 85.0 --margin 30.0 > /tmp/profit.json
$CLI verify --proof-type profit --file /tmp/profit.json --margin 30.0

# Stage 5: Cross-stage homomorphically linked sufficiency proof
$CLI prove-sufficiency --pid 10 --cid 1 --avail 50.0 --req 30.0 \
    --provider-witness /tmp/p10_wit.json --consumer-witness /tmp/c1_wit.json > /tmp/suff.json
# Verify linked proof against cm_avail from p10.json and cm_req from c1.json:
# $CLI verify --proof-type sufficiency --file /tmp/suff.json --cm-avail <CM_AVAIL> --cm-req <CM_REQ>

# Groth16 committed preference ordering (parallel via Rayon)
$CLI prove-preference-order --round-id 1 --pl-id 5 --role consumer --actor-id 1 \
    --ascending --candidates "4:1200,2:1500,7:1500,1:2400" > /tmp/pref.json
$CLI verify --proof-type preference --file /tmp/pref.json

# Stage 6: Audit ledger hash-chain, Merkle root, and inclusion proof
$CLI audit
$CLI verify-ledger
$CLI merkle-root
$CLI merkle-proof --entry-id 1

# Run 6-stage V2V simulation (baseline supply mode or 50% battery capacity cap)
$CLI simulate --consumers 10 --providers 10
$CLI simulate --consumers 10 --providers 10 --avail-fraction 0.5

# Run cryptographic benchmarks
$CLI benchmark --iters 5
```

## References
- **Baseline V2V Framework**: M. Shurrab et al., *"A Stable Matching Game for V2V Energy Sharing–A User Satisfaction Framework,"* IEEE TITS, vol. 23, no. 7, pp. 7601–7613, July 2022 ([GitHub](https://github.com/mohammed-shurrab/V2V_Energy_Sharing_Framework)).
- **Sigma Protocol Foundation**: Y. Wang, S. C.-K. Chau, Y. Zhou, *"Privacy-Preserving Energy Storage Sharing with Blockchain and Secure Multi-Party Computation,"* ACM SIGENERGY 2021.
- **SNARK Ecosystem**: [Circom](https://github.com/iden3/circom), [circomlib](https://github.com/iden3/circomlib), and [arkworks-rs](https://github.com/arkworks-rs).
