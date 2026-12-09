//! Strict parsers for the string-typed wire fields.
//!
//! The Go SDK is lenient in places (`common.HexToAddress` never fails,
//! `big.Int.SetString` accepts `+5` and `007`). This crate accepts exactly the
//! canonical forms the Go client emits and documents every divergence in
//! `docs/design.md`.

use alloy_primitives::{Address, B256, U256};

/// Decodes `0x`-prefixed hex (any letter case) into bytes. The prefix must be the
/// lowercase `0x` the Go SDK emits (`evm.BytesToHex`).
pub fn hex_bytes(value: &str) -> Option<Vec<u8>> {
    let digits = value.strip_prefix("0x")?;
    if digits.len() % 2 != 0 {
        return None;
    }
    let raw = digits.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

const fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parses an address: `0x` followed by exactly 40 hex digits, any letter case.
/// The EIP-55 checksum is not enforced, because Go compares addresses
/// case-insensitively (`strings.EqualFold`, `common.HexToAddress`).
pub fn address(value: &str) -> Option<Address> {
    let bytes = hex_bytes(value)?;
    (bytes.len() == 20).then(|| Address::from_slice(&bytes))
}

/// Parses a `bytes32`: `0x` followed by exactly 64 hex digits, any letter case
/// (`utils.go:20`, `channelIDRe`).
pub fn bytes32(value: &str) -> Option<B256> {
    let bytes = hex_bytes(value)?;
    (bytes.len() == 32).then(|| B256::from_slice(&bytes))
}

/// Parses a canonical base-10 `uint128`: `0`, or a non-empty digit string without
/// a leading zero, that fits in 128 bits.
pub fn canonical_u128(value: &str) -> Option<u128> {
    if !is_digits(value) || (value.len() > 1 && value.starts_with('0')) {
        return None;
    }
    value.parse::<u128>().ok()
}

/// Parses a non-negative base-10 integer made only of ASCII digits (leading zeros
/// allowed), as Go `parseRequirementsAmount` does (`facilitator/utils.go:332-342`).
/// Values that do not fit in 256 bits are rejected.
pub fn decimal_u256(value: &str) -> Option<U256> {
    if !is_digits(value) {
        return None;
    }
    U256::from_str_radix(value, 10).ok()
}

/// Parses a CAIP-2 EVM network `eip155:<chainId>` with a canonical, non-zero
/// decimal chain id (`mechanisms/evm/utils.go:165`, `GetEvmChainId`).
pub fn eip155_chain_id(network: &str) -> Option<u64> {
    let id = network.strip_prefix("eip155:")?;
    if !is_digits(id) || id.starts_with('0') {
        return None;
    }
    id.parse::<u64>().ok()
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_requires_lowercase_prefix_and_even_length() {
        assert_eq!(hex_bytes("0x"), Some(vec![]));
        assert_eq!(hex_bytes("0xAbCd"), Some(vec![0xab, 0xcd]));
        assert_eq!(hex_bytes("abcd"), None);
        assert_eq!(hex_bytes("0Xabcd"), None);
        assert_eq!(hex_bytes("0xabc"), None);
        assert_eq!(hex_bytes("0xzz"), None);
    }

    #[test]
    fn address_and_bytes32_lengths() {
        assert!(address("0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003").is_some());
        assert!(address("0x4020074e9dF2ce1deE5A9C1b5c3f541D02a100").is_none());
        assert!(bytes32(&format!("0x{}", "ab".repeat(32))).is_some());
        assert!(bytes32(&format!("0x{}", "ab".repeat(31))).is_none());
        assert!(bytes32("0x1").is_none());
    }

    #[test]
    fn canonical_u128_rules() {
        assert_eq!(canonical_u128("0"), Some(0));
        assert_eq!(canonical_u128("1000"), Some(1000));
        assert_eq!(canonical_u128(&u128::MAX.to_string()), Some(u128::MAX));
        assert_eq!(canonical_u128("340282366920938463463374607431768211456"), None);
        for bad in ["", "00", "01", "+1", "-1", "1e3", " 1", "1.0", "0x10"] {
            assert_eq!(canonical_u128(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn decimal_u256_allows_leading_zeros_only() {
        assert_eq!(decimal_u256("0010"), Some(U256::from(10)));
        assert_eq!(decimal_u256("0"), Some(U256::ZERO));
        for bad in ["", "-1", "+1", "1_000", "abc"] {
            assert_eq!(decimal_u256(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn chain_ids() {
        assert_eq!(eip155_chain_id("eip155:80002"), Some(80_002));
        assert_eq!(eip155_chain_id("eip155:8453"), Some(8453));
        for bad in ["eip155:", "eip155:0", "eip155:080002", "solana:1", "eip155:-1", "80002"] {
            assert_eq!(eip155_chain_id(bad), None, "{bad:?}");
        }
    }
}
