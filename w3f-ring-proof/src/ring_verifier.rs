use ark_ec::pairing::Pairing;
use ark_ec::twisted_edwards::{Affine, TECurveConfig};
use ark_ec::CurveGroup;
use ark_ff::{PrimeField, Zero};
use w3f_pcs::pcs::kzg::KZG;
use w3f_pcs::pcs::{RawVerifierKey, PCS};
use w3f_plonk_common::transcript::PlonkTranscript;
use w3f_plonk_common::verifier::PlonkVerifier;

use crate::multi_ring_batch_verifier::BatchVerifier;
use crate::piop::params::PiopParams;
use crate::piop::{FixedColumnsCommitted, PiopVerifier, VerifierKey};
use crate::{ArkTranscript, RingProof};
use ark_std::vec::Vec;

pub struct RingVerifier<F, CS, Jubjub, T = ArkTranscript>
where
    F: PrimeField,
    CS: PCS<F>,
    Jubjub: TECurveConfig<BaseField = F>,
    T: PlonkTranscript<F, CS>,
{
    pub(crate) piop_params: PiopParams<Affine<Jubjub>>,
    pub(crate) fixed_columns_committed: FixedColumnsCommitted<F, CS::C>,
    pub(crate) plonk_verifier: PlonkVerifier<F, CS, T>,
}

impl<F, CS, Jubjub, T> RingVerifier<F, CS, Jubjub, T>
where
    F: PrimeField,
    CS: PCS<F>,
    Jubjub: TECurveConfig<BaseField = F>,
    T: PlonkTranscript<F, CS>,
{
    pub fn init(
        verifier_key: VerifierKey<F, CS>,
        piop_params: PiopParams<Affine<Jubjub>>,
        empty_transcript: T,
    ) -> Self {
        let pcs_vk = verifier_key.pcs_raw_vk.prepare();
        let plonk_verifier = PlonkVerifier::init(pcs_vk, &verifier_key, empty_transcript);
        Self {
            piop_params,
            fixed_columns_committed: verifier_key.fixed_columns_committed,
            plonk_verifier,
        }
    }

    pub fn verify(&self, proof: RingProof<F, CS>, result: Affine<Jubjub>) -> bool {
        let (challenges, mut fs_rng) = self
            .plonk_verifier
            .restore_fs_with_rng::<PiopVerifier<_, _, Affine<Jubjub>>, _, _, _>(&result, &proof);
        let seed = self.piop_params.seed;
        let Some(seed_plus_result) = checked_add(seed, result) else {
            return false;
        };
        let domain_at_zeta = self.piop_params.domain.evaluate(challenges.zeta);
        let piop = PiopVerifier::<_, _, Affine<Jubjub>>::init(
            domain_at_zeta,
            self.fixed_columns_committed.clone(),
            proof.column_commitments.clone(),
            proof.columns_at_zeta.clone(),
            (seed.x, seed.y),
            (seed_plus_result.x, seed_plus_result.y),
        );

        self.plonk_verifier
            .verify(piop, proof, challenges, &mut fs_rng)
    }

    pub fn piop_params(&self) -> &PiopParams<Affine<Jubjub>> {
        &self.piop_params
    }

    pub fn pcs_vk(&self) -> &CS::VK {
        &self.plonk_verifier.pcs_vk
    }

    /// Verifies the proofs sequentially, pairing them with the results
    /// positionally. Fails if the two vectors differ in length.
    pub fn verify_batch(
        &self,
        proofs: Vec<RingProof<F, CS>>,
        results: Vec<Affine<Jubjub>>,
    ) -> bool {
        if proofs.len() != results.len() {
            return false;
        }
        for (proof, result) in proofs.into_iter().zip(results) {
            let res = self.verify(proof, result);
            if !res {
                return false;
            }
        }
        true
    }
}

impl<E, J, T> RingVerifier<E::ScalarField, KZG<E>, J, T>
where
    E: Pairing,
    J: TECurveConfig<BaseField = E::ScalarField>,
    T: PlonkTranscript<E::ScalarField, KZG<E>>,
{
    /// Verifies a batch of proofs against this ring in a single batched
    /// pairing check, using a [`BatchVerifier`] under the hood.
    /// Proofs are paired with the results positionally. Fails if the two
    /// vectors differ in length.
    pub fn verify_batch_kzg(
        &self,
        proofs: Vec<RingProof<E::ScalarField, KZG<E>>>,
        results: Vec<Affine<J>>,
    ) -> bool {
        if proofs.len() != results.len() {
            return false;
        }
        let mut batch = BatchVerifier::new(
            self.plonk_verifier.pcs_vk.clone(),
            self.plonk_verifier.transcript_prelude.clone(),
        );
        for (proof, result) in proofs.into_iter().zip(results) {
            if batch.push(self, proof, result).is_err() {
                return false;
            }
        }
        batch.verify()
    }
}

/// `a + b`, or `None` if it is a point at infinity. The twisted Edwards
/// addition is incomplete outside the prime-order subgroup, so crafted points
/// give `Z = 0`, and `into_affine` panics on it.
pub(crate) fn checked_add<P: TECurveConfig>(a: Affine<P>, b: Affine<P>) -> Option<Affine<P>> {
    let sum = a + b;
    (!sum.z.is_zero()).then(|| sum.into_affine())
}
