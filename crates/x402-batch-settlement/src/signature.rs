//! Strict ECDSA signature handling.
//!
//! `x402BatchSettlement` recovers payer-authorizer vouchers with `OpenZeppelin`
//! `ECDSA`, which accepts only 65-byte `r || s || v` signatures with
//! `v ∈ {27, 28}` and `s ≤ n/2`. The Go facilitator enforces the same form before
//! recovery (`utils.go:299-303`, `IsContractRecoverableSignature`;
//! `mechanisms/evm/signature.go:12-19`, `IsCanonicalECDSASignature`).
//!
//! The check matters: `alloy_primitives::Signature` silently normalises a high-`s`
//! signature before recovery, so without it a malleated signature would recover to
//! the right address offchain and then be rejected by the contract at claim time.

use alloy_primitives::{Address, B256, Signature, U256, uint};

use crate::error::VerifyError;
use crate::parse;

/// Half of the secp256k1 group order, `n / 2` (rounded down).
pub const SECP256K1_HALF_N: U256 = uint!(0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0_U256);

/// Length of an `r || s || v` signature.
pub const SIGNATURE_LEN: usize = 65;

/// A signature in the exact form the contract accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictSignature {
    bytes: [u8; SIGNATURE_LEN],
    inner: Signature,
}

impl StrictSignature {
    /// Parses `0x`-prefixed hex and enforces length, `v ∈ {27, 28}` and low `s`.
    ///
    /// # Errors
    ///
    /// [`VerifyError::MalformedSignature`], [`VerifyError::InvalidRecoveryId`] or
    /// [`VerifyError::NonCanonicalSignature`].
    pub fn parse_hex(value: &str) -> Result<Self, VerifyError> {
        let bytes =
            parse::hex_bytes(value).ok_or_else(|| VerifyError::MalformedSignature("not 0x-prefixed hex".to_owned()))?;
        Self::from_slice(&bytes)
    }

    /// Validates raw `r || s || v` bytes.
    ///
    /// # Errors
    ///
    /// See [`StrictSignature::parse_hex`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, VerifyError> {
        let bytes: [u8; SIGNATURE_LEN] = bytes.try_into().map_err(|_| {
            VerifyError::MalformedSignature(format!("expected {SIGNATURE_LEN} bytes, got {}", bytes.len()))
        })?;
        let y_parity = match bytes[64] {
            27 => false,
            28 => true,
            v => return Err(VerifyError::InvalidRecoveryId(v)),
        };
        let r = U256::from_be_slice(&bytes[..32]);
        let s = U256::from_be_slice(&bytes[32..64]);
        if s > SECP256K1_HALF_N {
            return Err(VerifyError::NonCanonicalSignature);
        }
        Ok(Self { bytes, inner: Signature::new(r, s, y_parity) })
    }

    /// Recovers the signer of `digest`.
    ///
    /// # Errors
    ///
    /// [`VerifyError::SignatureRecoveryFailed`] when `r`/`s` are out of range or no
    /// public key matches.
    pub fn recover(&self, digest: &B256) -> Result<Address, VerifyError> {
        self.inner
            .recover_address_from_prehash(digest)
            .map_err(|err| VerifyError::SignatureRecoveryFailed(err.to_string()))
    }

    /// The raw 65 bytes.
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    fn sig_with(s: U256, v: u8) -> Vec<u8> {
        let mut out = vec![0u8; 65];
        out[31] = 1; // r = 1
        out[32..64].copy_from_slice(&s.to_be_bytes::<32>());
        out[64] = v;
        out
    }

    #[test]
    fn half_n_constant_is_correct() {
        let n = uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256);
        assert_eq!(SECP256K1_HALF_N, n >> 1);
    }

    #[test]
    fn rejects_wrong_length_v_and_high_s() {
        let kind = |bytes: &[u8]| StrictSignature::from_slice(bytes).unwrap_err().kind();
        assert_eq!(kind(&[0u8; 64]), ErrorKind::MalformedSignature);
        assert_eq!(kind(&[0u8; 66]), ErrorKind::MalformedSignature);
        for v in [0u8, 1, 26, 29, 255] {
            assert_eq!(kind(&sig_with(U256::from(1), v)), ErrorKind::InvalidRecoveryId);
        }
        assert_eq!(kind(&sig_with(SECP256K1_HALF_N + U256::from(1), 27)), ErrorKind::NonCanonicalSignature);
        assert!(StrictSignature::from_slice(&sig_with(SECP256K1_HALF_N, 28)).is_ok());
    }

    #[test]
    fn zero_r_fails_recovery() {
        let mut bytes = sig_with(U256::from(1), 27);
        bytes[..32].fill(0);
        let sig = StrictSignature::from_slice(&bytes).expect("form is valid");
        assert_eq!(sig.recover(&B256::ZERO).unwrap_err().kind(), ErrorKind::SignatureRecoveryFailed);
    }
}
