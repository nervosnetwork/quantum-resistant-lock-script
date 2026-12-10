use crate::{Error, ParamId};
use ckb_std::assert_eq;
use fips205::traits::{SerDes, Verifier};

pub fn lengths(param_id: ParamId) -> (usize, usize) {
    match param_id {
        ParamId::Sha2128F => (
            fips205::slh_dsa_sha2_128f::PK_LEN,
            fips205::slh_dsa_sha2_128f::SIG_LEN,
        ),
        ParamId::Sha2128S => (
            fips205::slh_dsa_sha2_128s::PK_LEN,
            fips205::slh_dsa_sha2_128s::SIG_LEN,
        ),
        ParamId::Sha2192F => (
            fips205::slh_dsa_sha2_192f::PK_LEN,
            fips205::slh_dsa_sha2_192f::SIG_LEN,
        ),
        ParamId::Sha2192S => (
            fips205::slh_dsa_sha2_192s::PK_LEN,
            fips205::slh_dsa_sha2_192s::SIG_LEN,
        ),
        ParamId::Sha2256F => (
            fips205::slh_dsa_sha2_256f::PK_LEN,
            fips205::slh_dsa_sha2_256f::SIG_LEN,
        ),
        ParamId::Sha2256S => (
            fips205::slh_dsa_sha2_256s::PK_LEN,
            fips205::slh_dsa_sha2_256s::SIG_LEN,
        ),
        ParamId::Shake128F => (
            fips205::slh_dsa_shake_128f::PK_LEN,
            fips205::slh_dsa_shake_128f::SIG_LEN,
        ),
        ParamId::Shake128S => (
            fips205::slh_dsa_shake_128s::PK_LEN,
            fips205::slh_dsa_shake_128s::SIG_LEN,
        ),
        ParamId::Shake192F => (
            fips205::slh_dsa_shake_192f::PK_LEN,
            fips205::slh_dsa_shake_192f::SIG_LEN,
        ),
        ParamId::Shake192S => (
            fips205::slh_dsa_shake_192s::PK_LEN,
            fips205::slh_dsa_shake_192s::SIG_LEN,
        ),
        ParamId::Shake256F => (
            fips205::slh_dsa_shake_256f::PK_LEN,
            fips205::slh_dsa_shake_256f::SIG_LEN,
        ),
        ParamId::Shake256S => (
            fips205::slh_dsa_shake_256s::PK_LEN,
            fips205::slh_dsa_shake_256s::SIG_LEN,
        ),
    }
}

fn verify_inner<P, const PK_LEN: usize, const SIG_LEN: usize>(
    public_key: &[u8],
    signature: &[u8],
    message: &[u8],
) -> bool
where
    P: SerDes<ByteArray = [u8; PK_LEN]> + Verifier<Signature = [u8; SIG_LEN]>,
{
    assert_eq!(Error::InvalidPubkeyLength, public_key.len(), PK_LEN);
    let pk_bytes: &[u8; PK_LEN] = public_key.try_into().expect("parse public key length");
    let public_key = P::try_from_bytes(pk_bytes).expect("parse public key");
    assert_eq!(Error::InvalidSignatureLength, signature.len(), SIG_LEN);
    let sig_bytes: &[u8; SIG_LEN] = signature.try_into().expect("parse signature length");
    public_key.verify(message, sig_bytes, &[])
}

pub fn verify(param_id: ParamId, public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    match param_id {
        ParamId::Sha2128F => {
            use fips205::slh_dsa_sha2_128f as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Sha2128S => {
            use fips205::slh_dsa_sha2_128s as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Sha2192F => {
            use fips205::slh_dsa_sha2_192f as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Sha2192S => {
            use fips205::slh_dsa_sha2_192s as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Sha2256F => {
            use fips205::slh_dsa_sha2_256f as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Sha2256S => {
            use fips205::slh_dsa_sha2_256s as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Shake128F => {
            use fips205::slh_dsa_shake_128f as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Shake128S => {
            use fips205::slh_dsa_shake_128s as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Shake192F => {
            use fips205::slh_dsa_shake_192f as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Shake192S => {
            use fips205::slh_dsa_shake_192s as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Shake256F => {
            use fips205::slh_dsa_shake_256f as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
        ParamId::Shake256S => {
            use fips205::slh_dsa_shake_256s as slh;
            verify_inner::<slh::PublicKey, { slh::PK_LEN }, { slh::SIG_LEN }>(
                public_key, signature, message,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::Signer;
    use rand_core::OsRng;

    #[test]
    fn test_verify_zero_copy_sha2_128f() {
        let (pk, sk) = fips205::slh_dsa_sha2_128f::try_keygen_with_rng(&mut OsRng).unwrap();
        let msg = b"test message";
        let sig = sk.try_sign_with_rng(&mut OsRng, msg, &[], true).unwrap();
        let pk_bytes = pk.into_bytes();

        assert!(verify(ParamId::Sha2128F, &pk_bytes, &sig, msg));

        let mut bad_sig = sig;
        bad_sig[0] ^= 0xff;
        assert!(!verify(ParamId::Sha2128F, &pk_bytes, &bad_sig, msg));
        assert!(!verify(ParamId::Sha2128F, &pk_bytes, &sig, b"wrong msg"));
    }
}
