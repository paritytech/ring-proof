#![cfg_attr(not(feature = "std"), no_std)]
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use ark_std::rand::RngCore;
use w3f_pcs::pcs::PCS;

pub use piop::index;
pub use w3f_plonk_common::cond_select::CondSelect;
pub use w3f_plonk_common::domain::Domain;
use w3f_plonk_common::Proof;

pub use crate::piop::{params::PiopParams, FixedColumnsCommitted, ProverKey, VerifierKey};
use crate::piop::{RingCommitments, RingEvaluations};

pub mod multi_ring_batch_verifier;
pub mod piop;
pub mod ring;
pub mod ring_prover;
pub mod ring_verifier;

pub type RingProof<F, CS> = Proof<F, CS, RingCommitments<F, <CS as PCS<F>>::C>, RingEvaluations<F>>;

/// Polynomial Commitment Schemes.
pub use w3f_pcs::pcs;

#[derive(Clone)]
pub struct ArkTranscript(ark_transcript::Transcript);

impl<F: PrimeField, CS: PCS<F>> w3f_plonk_common::transcript::PlonkTranscript<F, CS>
    for ArkTranscript
{
    fn _128_bit_point(&mut self, label: &'static [u8]) -> F {
        self.0.challenge(label).read_reduce()
    }

    fn _add_serializable(&mut self, label: &'static [u8], message: &impl CanonicalSerialize) {
        self.0.label(label);
        self.0.append(message);
    }

    fn to_rng(mut self) -> impl RngCore {
        self.0.challenge(b"transcript_rng")
    }
}

impl ArkTranscript {
    pub fn new(label: &'static [u8]) -> Self {
        Self(ark_transcript::Transcript::new_labeled(label))
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::Bls12_381;
    use ark_ec::CurveGroup;
    use ark_ed_on_bls12_381_bandersnatch::{BandersnatchConfig, EdwardsAffine, Fq, Fr};
    use ark_std::ops::Mul;
    use ark_std::rand::Rng;
    use ark_std::{end_timer, start_timer, test_rng, UniformRand};
    use w3f_pcs::pcs::kzg::KZG;

    use w3f_plonk_common::test_helpers::random_vec;

    use crate::multi_ring_batch_verifier::{BatchItem, BatchVerifier};
    use crate::ring::{Ring, RingBuilderKey};
    use crate::ring_prover::RingProver;
    use crate::ring_verifier::RingVerifier;

    use super::*;

    fn _test_ring_proof<CS: PCS<Fq> + Clone>(
        domain_size: usize,
        batch_size: usize,
    ) -> (
        RingVerifier<Fq, CS, BandersnatchConfig>,
        Vec<(EdwardsAffine, RingProof<Fq, CS>)>,
    ) {
        let rng = &mut test_rng();

        let (pcs_params, piop_params) = setup::<_, CS>(rng, domain_size);
        let keyset_size = piop_params.keyset_part_size;
        let pks = random_vec::<EdwardsAffine, _>(keyset_size, rng);
        let (prover_key, verifier_key) = index::<_, CS, _>(&pcs_params, &piop_params, &pks);

        let prover = RingProver::init(
            prover_key.clone(),
            piop_params.clone(),
            0,
            ArkTranscript::new(b"w3f-ring-proof-test"),
        );

        let ring_verifier = RingVerifier::init(
            verifier_key,
            piop_params.clone(),
            ArkTranscript::new(b"w3f-ring-proof-test"),
        );
        let t_prove = start_timer!(|| {
            format!("Proving {batch_size} KZG ring-proofs with plonk, domain={domain_size}, max_keys={keyset_size}")
        });
        let claims: Vec<(EdwardsAffine, RingProof<Fq, CS>)> = (0..batch_size)
            .map(|_| {
                let pk_idx = rng.gen_range(0..keyset_size);
                let r = Fr::rand(rng);
                let (blinded_pk, mem_proof) = prover.rerandomize_pk(pk_idx, r);
                assert_eq!(blinded_pk, piop_params.blind_pk(pks[pk_idx], r));
                (blinded_pk, mem_proof)
            })
            .collect();
        end_timer!(t_prove);

        let t_verify =
            start_timer!(|| format!("Verifying {batch_size} KZG ring-proofs with plonk"));
        let (blinded_pks, proofs) = claims.iter().cloned().unzip();
        assert!(ring_verifier.verify_batch(proofs, blinded_pks));
        end_timer!(t_verify);
        (ring_verifier, claims)
    }

    #[test]
    // cargo test test_ring_proof_kzg --release --features="print-trace" -- --show-output
    fn test_ring_proof_kzg() {
        _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 1);
    }

    #[test]
    fn test_ring_proof_id() {
        _test_ring_proof::<pcs::IdentityCommitment>(2usize.pow(10), 1);
    }

    // `zip` would silently drop unmatched elements, reporting success for
    // inputs that received no verification at all (srlabs_findings#713).
    #[test]
    fn test_batch_length_mismatch_rejected() {
        let (verifier, mut claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 1);
        let (result, proof) = claims.pop().unwrap();
        assert!(verifier.verify(proof.clone(), result));

        assert!(!verifier.verify_batch(Vec::new(), vec![result]));
        assert!(!verifier.verify_batch(vec![proof.clone()], Vec::new()));
        assert!(!verifier.verify_batch_kzg(Vec::new(), vec![result]));
        assert!(!verifier.verify_batch_kzg(vec![proof], Vec::new()));
    }

    // Downstream users (ark-vrf, JAM) fix the ring proof size on the wire,
    // so any change of the proof encoding breaks them.
    #[test]
    fn test_ring_proof_size_is_stable() {
        let (_, claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 1);
        assert_eq!(claims[0].1.compressed_size(), 592);
    }

    // The ring quotient has degree `3n`. In three chunks the prover needs an SRS
    // of `n + 1` powers instead of `3n + 1`. Both verifiers must recombine the chunks.
    #[test]
    fn test_ring_proof_with_quotient_chunks() {
        use crate::piop::{PiopProver, PiopVerifier};
        use w3f_plonk_common::kzg_acc::{KzgAccumulator, KzgOpeningAt2Points};
        use w3f_plonk_common::prover::PlonkProver;

        const CHUNKS: usize = 3;
        let rng = &mut test_rng();
        let domain_size = 2usize.pow(9);
        let pcs_params = KZG::<Bls12_381>::setup(domain_size, rng);
        let piop_params = PiopParams::rand(domain_size, rng);
        let pks = random_vec::<EdwardsAffine, _>(piop_params.keyset_part_size, rng);
        let (prover_key, verifier_key) =
            index::<_, KZG<Bls12_381>, _>(&pcs_params, &piop_params, &pks);

        let k = rng.gen_range(0..pks.len());
        let blinding = Fr::rand(rng);
        let result = piop_params.blind_pk(pks[k], blinding);
        let piop = PiopProver::build(&piop_params, prover_key.fixed_columns, k, blinding);
        let prover = PlonkProver::init(
            prover_key.pcs_ck,
            verifier_key.clone(),
            ArkTranscript::new(b"w3f-ring-proof-test"),
        );
        let proof = prover.prove::<_, CHUNKS>(piop);

        let verifier = RingVerifier::<_, _, BandersnatchConfig>::init(
            verifier_key,
            piop_params,
            ArkTranscript::new(b"w3f-ring-proof-test"),
        );
        let (challenges, mut fs_rng) = verifier
            .plonk_verifier
            .restore_fs_with_rng::<PiopVerifier<_, _, EdwardsAffine>, _, _, CHUNKS>(
                &result, &proof,
            );
        let seed = verifier.piop_params.seed;
        let seed_plus_result = (seed + result).into_affine();
        let piop_verifier = || {
            PiopVerifier::<_, _, EdwardsAffine>::init(
                verifier.piop_params.domain.evaluate(challenges.zeta),
                verifier.fixed_columns_committed.clone(),
                proof.column_commitments.clone(),
                proof.columns_at_zeta.clone(),
                (seed.x, seed.y),
                (seed_plus_result.x, seed_plus_result.y),
            )
        };

        let mut acc = KzgAccumulator::<Bls12_381>::new(verifier.pcs_vk().clone());
        let openings = KzgOpeningAt2Points::new(piop_verifier(), proof.clone(), challenges.clone());
        acc.accumulate(&openings, Fq::rand(&mut fs_rng));
        assert!(acc.verify());
        assert!(verifier
            .plonk_verifier
            .verify(piop_verifier(), proof, challenges, &mut fs_rng));
    }

    #[test]
    fn test_lagrangian_commitment() {
        let rng = &mut test_rng();

        let domain_size = 2usize.pow(9);

        let (pcs_params, piop_params) = setup::<_, KZG<Bls12_381>>(rng, domain_size);
        let ring_builder_key = RingBuilderKey::from_srs(&pcs_params, domain_size);

        let max_keyset_size = piop_params.keyset_part_size;
        let keyset_size: usize = rng.gen_range(0..max_keyset_size);
        let pks = random_vec::<EdwardsAffine, _>(keyset_size, rng);

        let (_, verifier_key) = index::<_, KZG<Bls12_381>, _>(&pcs_params, &piop_params, &pks);

        let ring = Ring::<_, Bls12_381, _>::with_keys(&piop_params, &pks, &ring_builder_key);

        let fixed_columns_committed = FixedColumnsCommitted::from_ring(&ring);
        assert_eq!(
            fixed_columns_committed,
            verifier_key.fixed_columns_committed
        );
    }

    pub fn setup<R: Rng, CS: PCS<Fq>>(
        rng: &mut R,
        domain_size: usize,
    ) -> (CS::Params, PiopParams<EdwardsAffine>) {
        let setup_degree = 3 * domain_size;
        let pcs_params = CS::setup(setup_degree, rng);
        let piop_params = PiopParams::rand(domain_size, rng);
        (pcs_params, piop_params)
    }

    // cargo test test_ring_proof_batch_kzg_verification --release --features="print-trace" -- --show-output
    //
    // Batch vs sequential verification times (ms):
    //
    // | proofs | sequential | batch  | speedup |
    // |--------|------------|--------|---------|
    // | 1      | 3.032      | 2.790  | 1.09x   |
    // | 2      | 6.425      | 3.218  | 2.00x   |
    // | 4      | 11.968     | 5.122  | 2.34x   |
    // | 8      | 23.922     | 6.487  | 3.69x   |
    // | 16     | 47.773     | 10.002 | 4.78x   |
    // | 32     | 95.570     | 16.601 | 5.76x   |
    // | 64     | 210.959    | 29.484 | 7.15x   |
    // | 128    | 422.217    | 52.170 | 8.09x   |
    // | 256    | 762.874    | 85.164 | 8.96x   |
    //
    // Sequential verification scales linearly with proof count.
    // Batch verification scales sub-linearly.
    #[test]
    fn test_ring_proof_batch_kzg_verification() {
        let batch_size: usize = 2;
        let domain_size = 2usize.pow(9);
        let (verifier, claims) = _test_ring_proof::<KZG<Bls12_381>>(domain_size, batch_size);
        let (blinded_pks, proofs) = claims.into_iter().unzip();
        let t_batch_verify =
            start_timer!(|| format!("Batch-verifying {batch_size} KZG ring-proofs with plonk"));
        assert!(verifier.verify_batch_kzg(proofs, blinded_pks));
        end_timer!(t_batch_verify);
    }

    #[test]
    fn test_multi_ring_batch_verify_kzg() {
        let rng = &mut test_rng();
        let domain_size = 2usize.pow(9);
        let proofs_per_ring = 4;

        let (pcs_params, piop_params) = setup::<_, KZG<Bls12_381>>(rng, domain_size);

        // Ring A
        let keyset_size_a = piop_params.keyset_part_size;
        let pks_a = random_vec::<EdwardsAffine, _>(keyset_size_a, rng);
        let (prover_key_a, verifier_key_a) =
            index::<_, KZG<Bls12_381>, _>(&pcs_params, &piop_params, &pks_a);

        // Ring B (smaller keyset)
        let keyset_size_b = piop_params.keyset_part_size / 2;
        let pks_b = random_vec::<EdwardsAffine, _>(keyset_size_b, rng);
        let (prover_key_b, verifier_key_b) =
            index::<_, KZG<Bls12_381>, _>(&pcs_params, &piop_params, &pks_b);

        let mut generate_claims = |prover_key: &ProverKey<Fq, KZG<Bls12_381>, EdwardsAffine>,
                                   pks: &[EdwardsAffine],
                                   keyset_size: usize| {
            (0..proofs_per_ring)
                .map(|_| {
                    let prover_idx = rng.gen_range(0..keyset_size);
                    let prover = RingProver::init(
                        prover_key.clone(),
                        piop_params.clone(),
                        prover_idx,
                        ArkTranscript::new(b"w3f-ring-proof-test"),
                    );
                    let blinding_factor = Fr::rand(rng);
                    let blinded_pk =
                        (pks[prover_idx] + piop_params.h.mul(blinding_factor)).into_affine();
                    let proof = prover.prove(blinding_factor);
                    (blinded_pk, proof)
                })
                .collect::<Vec<_>>()
        };

        let claims_a = generate_claims(&prover_key_a, &pks_a, keyset_size_a);
        let claims_b = generate_claims(&prover_key_b, &pks_b, keyset_size_b);

        let verifier_a = RingVerifier::init(
            verifier_key_a,
            piop_params.clone(),
            ArkTranscript::new(b"w3f-ring-proof-test"),
        );
        let verifier_b = RingVerifier::init(
            verifier_key_b,
            piop_params,
            ArkTranscript::new(b"w3f-ring-proof-test"),
        );

        // Sanity: individual verification
        for (result, proof) in &claims_a {
            assert!(verifier_a.verify(proof.clone(), *result));
        }
        for (result, proof) in &claims_b {
            assert!(verifier_b.verify(proof.clone(), *result));
        }

        // Multi-ring batch verification
        let mut batch = BatchVerifier::new(
            verifier_a.pcs_vk().clone(),
            verifier_a.plonk_verifier.transcript_prelude.clone(),
        );
        for (result, proof) in claims_a {
            batch.push(&verifier_a, proof, result).unwrap();
        }
        for (result, proof) in claims_b {
            batch.push(&verifier_b, proof, result).unwrap();
        }
        assert!(batch.verify());
    }

    // The batch accepts invalid proofs when their randomized opening errors
    // cancel. If the randomizer of a proof depends on that proof only, a
    // prover who controls the batch can pick proofs that cancel
    // (eng_findings#43). So the randomizer must change with the other proofs
    // of the batch and with the position.
    #[test]
    fn batch_randomizers_depend_on_the_whole_batch() {
        let (verifier, claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 3);
        let randomizers = |batch_items: &[usize]| {
            let mut batch = BatchVerifier::new(
                verifier.pcs_vk().clone(),
                verifier.plonk_verifier.transcript_prelude.clone(),
            );
            for &item in batch_items {
                let (result, proof) = &claims[item];
                batch.push(&verifier, proof.clone(), *result).unwrap();
            }
            batch.randomizers().collect::<Vec<_>>()
        };
        let (a, b, c) = (0, 1, 2);

        let ab = randomizers(&[a, b]);
        assert_eq!(ab, randomizers(&[a, b]));
        assert_ne!(ab[0], randomizers(&[a, c])[0]);
        assert_ne!(ab[0], randomizers(&[b, a])[1]);
    }

    // A degenerate randomizer (for example zero) keeps the pairing identity
    // for every batch, so a batch of valid proofs does not detect it. Only a
    // batch with an invalid item does.
    #[test]
    fn batch_rejects_a_tampered_item() {
        let (verifier, claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 3);
        let (results, proofs): (Vec<_>, Vec<_>) = claims.into_iter().unzip();
        assert!(verifier.verify_batch_kzg(proofs.clone(), results.clone()));

        // The third proof is paired with the result of the first one.
        let tampered_results = vec![results[0], results[1], results[0]];
        assert!(!verifier.verify_batch_kzg(proofs.clone(), tampered_results.clone()));

        let mut batch = BatchVerifier::new(
            verifier.pcs_vk().clone(),
            verifier.plonk_verifier.transcript_prelude.clone(),
        );
        for (proof, result) in proofs.into_iter().zip(tampered_results) {
            batch.push(&verifier, proof, result).unwrap();
        }
        assert!(!batch.verify());
    }

    fn point_with_z_zero_sum(seed: EdwardsAffine) -> EdwardsAffine {
        use ark_ec::twisted_edwards::TECurveConfig;
        use ark_ff::Field;

        let (a, d) = (BandersnatchConfig::COEFF_A, BandersnatchConfig::COEFF_D);
        EdwardsAffine::new_unchecked(
            ((a * d).sqrt().unwrap() * seed.x).inverse().unwrap(),
            (a / d).sqrt().unwrap() / seed.y,
        )
    }

    #[test]
    fn verifier_rejects_a_result_with_sum_at_infinity() {
        use ark_ff::Zero;

        let (verifier, claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 1);
        let (result, proof) = claims[0].clone();

        let seed = verifier.piop_params.seed;
        let crafted = point_with_z_zero_sum(seed);
        assert!(crafted.is_on_curve());
        assert!((seed + crafted).z.is_zero());

        let proofs = vec![proof.clone(), proof.clone()];
        assert!(BatchItem::new(&verifier, proof.clone(), crafted).is_none());

        // A caller can ignore the `Err` of `push`. The batch without the
        // crafted item is valid or empty, so the batch must stay failed:
        // later pushes and `verify` return false.
        let new_batch = || {
            BatchVerifier::new(
                verifier.pcs_vk().clone(),
                verifier.plonk_verifier.transcript_prelude.clone(),
            )
        };
        let mut batch = new_batch();
        assert!(batch.push(&verifier, proof.clone(), result).is_ok());
        assert!(batch.push(&verifier, proof.clone(), crafted).is_err());
        assert!(batch.push(&verifier, proof.clone(), result).is_err());
        assert!(!batch.verify());
        let mut batch = new_batch();
        assert!(batch.push(&verifier, proof.clone(), crafted).is_err());
        assert!(!batch.verify());

        assert!(!verifier.verify(proof, crafted));
        assert!(!verifier.verify_batch(proofs.clone(), vec![result, crafted]));
        assert!(!verifier.verify_batch_kzg(proofs, vec![result, crafted]));
    }

    // `BandersnatchSha512Tai::ACCUMULATOR_BASE` of ark-vrf 0.6.2, in twisted Edwards form.
    const SW_SUITE_SEED: EdwardsAffine = EdwardsAffine::new_unchecked(
        ark_ff::MontFp!(
            "2700401890472116665171459958168070562291641525672430967222780402008699097111"
        ),
        ark_ff::MontFp!(
            "33218820156297799156381663545258479373592846405368020030408928249778383870519"
        ),
    );

    // ark-vrf's short Weierstrass Bandersnatch suite has a seed outside the
    // prime-order subgroup. With such a seed, a prime-order result can give
    // `Z = 0`, so a subgroup check on the result does not prevent the panic.
    #[test]
    fn verifier_rejects_a_prime_order_result_with_an_off_subgroup_seed() {
        use ark_ff::Zero;

        let (mut verifier, claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 1);
        let proof = claims[0].1.clone();

        let seed = SW_SUITE_SEED;
        verifier.piop_params.seed = seed;
        let result = point_with_z_zero_sum(seed);
        assert!(seed.is_on_curve() && !seed.is_in_correct_subgroup_assuming_on_curve());
        assert!(result.is_on_curve() && result.is_in_correct_subgroup_assuming_on_curve());
        assert!((seed + result).z.is_zero());

        assert!(!verifier.verify(proof.clone(), result));
        assert!(BatchItem::new(&verifier, proof, result).is_none());
    }

    // The steps of `BatchItem::new` with a subgroup check on the result in
    // place of `checked_add`. The result passes the check, and `into_affine`
    // panics on `Z = 0`. A user can send such a result on purpose: it is a
    // valid prime-order point, so checked deserialization also accepts it.
    #[test]
    #[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
    fn subgroup_check_on_the_result_does_not_prevent_the_panic() {
        use crate::piop::PiopVerifier;

        let (mut verifier, claims) = _test_ring_proof::<KZG<Bls12_381>>(2usize.pow(9), 1);
        let proof = claims[0].1.clone();
        verifier.piop_params.seed = SW_SUITE_SEED;
        let result = point_with_z_zero_sum(SW_SUITE_SEED);

        let _ = verifier
            .plonk_verifier
            .restore_fs_with_rng::<PiopVerifier<_, _, EdwardsAffine>, _, _, _>(&result, &proof);
        let seed = verifier.piop_params.seed;
        if !result.is_in_correct_subgroup_assuming_on_curve() {
            return;
        }
        let _seed_plus_result = (seed + result).into_affine();
    }
}
