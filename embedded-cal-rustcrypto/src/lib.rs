// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: Inria-AIO, Cryspen, and Christian Amsüss

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

mod aead;
mod dh;
mod hash;
mod hmac;
mod rng;
mod sign;

#[cfg(any(feature = "standalone", test))]
mod standalone;

#[cfg(any(feature = "standalone", test))]
pub use standalone::Standalone;

use digest::Digest;
use embedded_cal::accessor::*;

pub struct RustcryptoCalExtender<Base> {
    #[cfg(not(feature = "alloc"))]
    aead_buffer: [u8; 1024],
    _private: (),
    base: Base,
}

impl<Base> RustcryptoCalExtender<Base> {
    pub const fn new_extending(base: Base) -> Self {
        Self {
            #[cfg(not(feature = "alloc"))]
            aead_buffer: [0; _],
            _private: (),
            base,
        }
    }

    fn collect_aad(&mut self, aad: impl embedded_cal::AadGenerator) -> impl AsRef<[u8]> {
        #[cfg(feature = "alloc")]
        {
            aad.items()
                .flatten()
                .copied()
                .collect::<alloc::vec::Vec<_>>()
        }

        #[cfg(not(feature = "alloc"))]
        {
            let mut cursor = 0;
            for slice in aad.items() {
                self.aead_buffer[cursor..][..slice.len()].copy_from_slice(slice);
                cursor += slice.len();
            }
            &self.aead_buffer[..cursor]
        }
    }
}

impl<Base> embedded_cal::Cal for RustcryptoCalExtender<Base>
where
    Base: embedded_cal::Cal + rand_core::TryCryptoRng<Error = core::convert::Infallible>,
{
    type DhProvider = Self;
    type AeadProvider = Self;
    type HashProvider = Self;
    type HmacProvider = Self;
    type SignProvider = Self;

    fn dh(&mut self) -> &mut Self::DhProvider {
        self
    }
    fn aead(&mut self) -> &mut Self::AeadProvider {
        self
    }
    fn hash(&mut self) -> &mut Self::HashProvider {
        self
    }
    fn hmac(&mut self) -> &mut Self::HmacProvider {
        self
    }
    fn sign(&mut self) -> &mut Self::SignProvider {
        self
    }
}

impl<Base: embedded_cal::Cal + embedded_cal::plumbing::hash::Sha2Short>
    embedded_cal::plumbing::hash::Sha2Short for RustcryptoCalExtender<Base>
{
    const SUPPORTED: bool = Base::SUPPORTED;
    const SEND_PADDING: bool = Base::SEND_PADDING;
    const FIRST_CHUNK_SIZE: usize = Base::FIRST_CHUNK_SIZE;
    const UPDATE_MULTICHUNK: bool = Base::UPDATE_MULTICHUNK;

    type State = Base::State;

    fn init(&mut self, variant: embedded_cal::plumbing::hash::Sha2ShortVariant) -> Self::State {
        self.base.init(variant)
    }

    fn update(&mut self, instance: &mut Self::State, data: &[u8]) {
        self.base.update(instance, data)
    }

    fn finalize(&mut self, instance: Self::State, last_chunk: &[u8], target: &mut [u8]) {
        self.base.finalize(instance, last_chunk, target)
    }
}

impl<Base: embedded_cal::Cal + embedded_cal::plumbing::hash::Hash>
    embedded_cal::plumbing::hash::Hash for RustcryptoCalExtender<Base>
{
}

impl<Base: embedded_cal::Cal + embedded_cal::plumbing::ec::Ec> embedded_cal::plumbing::ec::Ec
    for RustcryptoCalExtender<Base>
{
    const MAX_SCALAR_LENGTH: usize = Base::MAX_SCALAR_LENGTH;

    type PrimitivesP256 = Base::PrimitivesP256;
    type PrimitivesX25519 = Base::PrimitivesX25519;
    type PrimitivesX448 = Base::PrimitivesX448;

    fn p256(&mut self) -> &mut Self::PrimitivesP256 {
        self.base.p256()
    }

    fn x25519(&mut self) -> &mut Self::PrimitivesX25519 {
        self.base.x25519()
    }

    fn x448(&mut self) -> &mut Self::PrimitivesX448 {
        self.base.x448()
    }
}

impl<Base: embedded_cal::Cal + embedded_cal::plumbing::ecdsa::Ecdsa>
    embedded_cal::plumbing::ecdsa::Ecdsa for RustcryptoCalExtender<Base>
{
    const SUPPORTED: bool = Base::SUPPORTED;

    fn ecdsa_p256_generate(&mut self) -> embedded_cal::plumbing::ec::P256ScalarOf<Self> {
        self.base.ecdsa_p256_generate()
    }

    fn ecdsa_p256_sign(
        &mut self,
        d: &embedded_cal::plumbing::ec::P256ScalarOf<Self>,
        h: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        self.base.ecdsa_p256_sign(d, h)
    }

    fn ecdsa_p256_verify(
        &mut self,
        q: &embedded_cal::plumbing::ec::P256PointOf<Self>,
        h: &[u8; 32],
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<(), embedded_cal::SignatureInvalid> {
        self.base.ecdsa_p256_verify(q, h, r, s)
    }
}

impl<Base: embedded_cal::Cal + embedded_cal::plumbing::Plumbing> embedded_cal::plumbing::Plumbing
    for RustcryptoCalExtender<Base>
{
}

#[cfg(test)]
mod tests {
    use embedded_cal_testvectors as testvectors;

    use super::*;

    #[test]
    fn test_hash_algorithm_sha256() {
        let mut cal = Standalone::standalone();

        embedded_cal::test_hash_algorithm_sha256::<HashAlgorithmOf<Standalone>>();
        testvectors::test_hash_algorithm_sha256(&mut cal);
    }

    #[test]
    fn test_hmac_sha256() {
        let mut cal = Standalone::standalone();

        embedded_cal::test_hmac_algorithm_hmacsha256::<HmacAlgorithmOf<Standalone>>();
        testvectors::test_hmac_sha256(&mut cal);
    }

    #[test]
    fn test_hkdf_sha256() {
        let mut cal = Standalone::standalone();

        testvectors::test_hkdf_sha256(&mut cal);
    }

    #[test]
    fn test_aead_aesccm_16_64_128() {
        let mut cal = Standalone::standalone();

        testvectors::aead::aes_ccm::test_16_64_128(&mut cal);
    }

    #[test]
    fn test_dh() {
        use embedded_cal::DhAlgorithm;

        let mut cal = Standalone::standalone();

        embedded_cal::test_dh_algorithm_ecdh_p256::<Standalone>();

        // For lack of loading, we only run a live test

        let p256 = DhAlgorithm::from_cose_ecdh(1).unwrap();
        let x25519 = DhAlgorithm::from_cose_ecdh(4).unwrap();

        embedded_cal::test_dh_selftest(&mut cal, p256);
        embedded_cal::test_dh_selftest(&mut cal, x25519);

        for vec in testvectors::dh::RFC7748_X25519 {
            vec.test_with(&mut cal);
        }

        for vec in testvectors::dh::RFC5903_P256 {
            vec.test_with(&mut cal);
        }
    }

    #[test]
    fn test_aead_aesccm_16_64_256() {
        let mut cal = Standalone::standalone();

        testvectors::aead::aes_ccm::test_16_64_256(&mut cal);
    }

    #[test]
    fn test_plumbing_passon() {
        fn f(_cal: impl embedded_cal::plumbing::Plumbing) {}
        f(RustcryptoCalExtender::new_extending(
            embedded_cal::empty::EmptyCal,
        ))
    }

    #[test]
    fn test_ecdsa_p256() {
        let mut cal = Standalone::standalone();

        for vec in testvectors::sign::ECDSA_P256 {
            vec.test_with(&mut cal);
        }
    }
}
