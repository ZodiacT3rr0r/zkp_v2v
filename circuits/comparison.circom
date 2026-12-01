// Circom committed comparison circuit for V2V ZKP utility preference ordering.
//
// PURPOSE:
//   Proves that two privately committed 64-bit utility scores satisfy:
//     - utility_a >  utility_b  when public input `strict == 1`
//     - utility_a >= utility_b  when public input `strict == 0`
//   while cryptographically binding:
//     1. utility_a and utility_b to public Poseidon(2) commitments `cm_a`, `cm_b`
//     2. 64-bit range checks via Num2Bits(64) on both utility_a and utility_b
//        (prevents BN254 scalar-field wrap-around in LessThan)
//     3. public `context_id` into a quadratic R1CS constraint
//        (binds the proof to (round, PL, role, actor, cand_a, cand_b) against replay)
//
// SIGNALS:
//   Private witnesses:
//     utility_a — 64-bit utility/profit of preferred option A
//     salt_a    — random BN254 Fr blinding factor for option A
//     utility_b — 64-bit utility/profit of alternative option B
//     salt_b    — random BN254 Fr blinding factor for option B
//   Public inputs:
//     cm_a       — Poseidon(utility_a, salt_a)
//     cm_b       — Poseidon(utility_b, salt_b)
//     strict     — 1 for strict inequality (a > b), 0 for non-strict (a >= b)
//     context_id — domain-separated SHA-256 hash of (round, pl_id, role, actor_id, cand_a, cand_b) mod r
//   Public output:
//     result     — constrained to equal 1

pragma circom 2.0.0;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";

template CommittedUtilityComparison(n) {
    // Private witnesses
    signal input utility_a;
    signal input salt_a;
    signal input utility_b;
    signal input salt_b;

    // Public inputs
    signal input cm_a;
    signal input cm_b;
    signal input strict;
    signal input context_id;

    // Public output (must equal 1)
    signal output result;

    // 1. Enforce strict ∈ {0, 1}
    strict * (strict - 1) === 0;

    // 2. Enforce 64-bit range on both utilities to prevent BN254 field wrap-around
    component a_bits = Num2Bits(n);
    a_bits.in <== utility_a;

    component b_bits = Num2Bits(n);
    b_bits.in <== utility_b;

    // 3. Cryptographically bind private utilities to public Poseidon commitments
    component hash_a = Poseidon(2);
    hash_a.inputs[0] <== utility_a;
    hash_a.inputs[1] <== salt_a;
    hash_a.out === cm_a;

    component hash_b = Poseidon(2);
    hash_b.inputs[0] <== utility_b;
    hash_b.inputs[1] <== salt_b;
    hash_b.out === cm_b;

    // 4. Inequality check:
    //    strict == 1 => utility_b < utility_a         (i.e., utility_a >  utility_b)
    //    strict == 0 => utility_b < utility_a + 1     (i.e., utility_a >= utility_b)
    //    Both inputs are strictly < 2^(n+1), so LessThan(n+1) is exact with no wrap-around.
    component lt = LessThan(n + 1);
    lt.in[0] <== utility_b;
    lt.in[1] <== utility_a + 1 - strict;
    result <== lt.out;
    result === 1;

    // 5. Anchor context_id in a non-trivial quadratic constraint so Circom's
    //    optimizer cannot prune it from the R1CS public input wires.
    signal context_anchor;
    context_anchor <== context_id * context_id;
}

component main {public [cm_a, cm_b, strict, context_id]} = CommittedUtilityComparison(64);
