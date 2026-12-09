//! Contract bindings, committed artifacts and the deployed-code check.
//!
//! The ABI subset below is hand-written with `sol!`; the test
//! `abi_matches_artifact` checks every selector and event topic against the committed
//! `contracts/x402BatchSettlement.abi.json`.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, U256, address, b256, keccak256};
use alloy_sol_types::{SolStruct, SolValue};
use serde::Deserialize;
use x402_batch_settlement::eip712::{self, ChannelConfig as SolChannelConfig};

pub use x402_batch_settlement::constants::BATCH_SETTLEMENT_ADDRESS;

/// `ERC3009DepositCollector` CREATE2 address (Go SDK `ERC3009DepositCollectorAddress`).
pub const ERC3009_COLLECTOR_ADDRESS: Address = address!("0x4020806089470a89826cB9fB1f4059150b550004");
/// Arachnid deterministic deployment proxy.
pub const CREATE2_DEPLOYER: Address = address!("0x4e59b44847b379578588920cA78FbF26c0B4956C");
/// Upstream CREATE2 salt of `x402BatchSettlement`.
pub const BATCH_SALT: B256 = b256!("0x000000000000000000000000000000000000000000000000e000000005be885c");
/// Upstream CREATE2 salt of `ERC3009DepositCollector`.
pub const ERC3009_COLLECTOR_SALT: B256 = b256!("0x0000000000000000000000000000000000000000000000001800000007a95284");

#[allow(missing_docs, clippy::pub_underscore_fields)]
mod sol_types {
    alloy_sol_types::sol! {
        /// Subset of `x402BatchSettlement` used by the hub.
        #[derive(Debug, PartialEq, Eq)]
        interface IBatchSettlement {
            struct ChannelConfig {
                address payer;
                address payerAuthorizer;
                address receiver;
                address receiverAuthorizer;
                address token;
                uint40 withdrawDelay;
                bytes32 salt;
            }
            struct Voucher {
                ChannelConfig channel;
                uint128 maxClaimableAmount;
            }
            struct VoucherClaim {
                Voucher voucher;
                bytes signature;
                uint128 totalClaimed;
            }

            function deposit(ChannelConfig config, uint128 amount, address collector, bytes collectorData) external;
            function claimWithSignature(VoucherClaim[] voucherClaims, bytes authorizerSignature) external;
            function settle(address receiver, address token) external;
            function channels(bytes32 channelId) external view returns (uint128 balance, uint128 totalClaimed);
            function pendingWithdrawals(bytes32 channelId) external view returns (uint128 amount, uint40 initiatedAt);
            function refundNonce(bytes32 channelId) external view returns (uint256);
            function receivers(address receiver, address token) external view returns (uint128 totalClaimed, uint128 totalSettled);
            function getClaimBatchDigest(VoucherClaim[] voucherClaims) external view returns (bytes32);
            function getChannelId(ChannelConfig config) external view returns (bytes32);

            event Deposited(bytes32 indexed channelId, address indexed sender, uint128 amount, uint128 newBalance);
            event Claimed(bytes32 indexed channelId, address indexed sender, uint128 claimAmount, uint128 newTotalClaimed);
            event Settled(address indexed receiver, address indexed token, address indexed sender, uint128 amount);
            event WithdrawInitiated(bytes32 indexed channelId, uint128 amount, uint40 finalizeAfter);
            event WithdrawFinalized(bytes32 indexed channelId, address indexed sender, uint128 amount);
        }

        /// ERC-20 + ERC-3009 subset of the token (`FiatToken` v2.2, `MockUSDC3009`).
        #[derive(Debug, PartialEq, Eq)]
        interface IToken {
            function balanceOf(address account) external view returns (uint256);
            function authorizationState(address authorizer, bytes32 nonce) external view returns (bool);
            function mint(address to, uint256 value) external;
            event Transfer(address indexed from, address indexed to, uint256 value);
        }

        /// EIP-712 row of a signed claim batch (`CLAIM_ENTRY_TYPEHASH`).
        #[derive(Debug, PartialEq, Eq)]
        struct ClaimEntry {
            bytes32 channelId;
            uint128 maxClaimableAmount;
            uint128 totalClaimed;
        }

        /// EIP-712 claim batch the `receiverAuthorizer` signs (`CLAIM_BATCH_TYPEHASH`).
        #[derive(Debug, PartialEq, Eq)]
        struct ClaimBatch {
            ClaimEntry[] claims;
        }

        /// ERC-3009 `ReceiveWithAuthorization` (token EIP-712 domain).
        #[derive(Debug, PartialEq, Eq)]
        struct ReceiveWithAuthorization {
            address from;
            address to;
            uint256 value;
            uint256 validAfter;
            uint256 validBefore;
            bytes32 nonce;
        }
    }
}

pub use sol_types::{ClaimBatch, ClaimEntry, IBatchSettlement, IToken, ReceiveWithAuthorization};

/// Converts the R1 EIP-712 channel config into the contract ABI struct.
pub fn to_contract_config(config: &SolChannelConfig) -> IBatchSettlement::ChannelConfig {
    IBatchSettlement::ChannelConfig {
        payer: config.payer,
        payerAuthorizer: config.payerAuthorizer,
        receiver: config.receiver,
        receiverAuthorizer: config.receiverAuthorizer,
        token: config.token,
        withdrawDelay: config.withdrawDelay,
        salt: config.salt,
    }
}

/// Converts the contract ABI struct into the R1 EIP-712 channel config.
pub fn from_contract_config(config: &IBatchSettlement::ChannelConfig) -> SolChannelConfig {
    SolChannelConfig {
        payer: config.payer,
        payerAuthorizer: config.payerAuthorizer,
        receiver: config.receiver,
        receiverAuthorizer: config.receiverAuthorizer,
        token: config.token,
        withdrawDelay: config.withdrawDelay,
        salt: config.salt,
    }
}

/// `getClaimBatchDigest` computed off-chain: EIP-712 `ClaimBatch` under the
/// batch-settlement domain.
pub fn claim_batch_digest(claims: &[IBatchSettlement::VoucherClaim], chain_id: u64) -> B256 {
    let domain = eip712::domain(chain_id, BATCH_SETTLEMENT_ADDRESS);
    let entries = claims
        .iter()
        .map(|claim| ClaimEntry {
            channelId: eip712::channel_id(&from_contract_config(&claim.voucher.channel), &domain),
            maxClaimableAmount: claim.voucher.maxClaimableAmount,
            totalClaimed: claim.totalClaimed,
        })
        .collect();
    ClaimBatch { claims: entries }.eip712_signing_hash(&domain)
}

/// ERC-3009 nonce of a deposit: `keccak256(abi.encode(channelId, salt))`.
pub fn erc3009_deposit_nonce(channel_id: B256, salt: U256) -> B256 {
    keccak256((channel_id, salt).abi_encode_params())
}

/// `collectorData` of an ERC-3009 deposit:
/// `abi.encode(uint256 validAfter, uint256 validBefore, uint256 salt, bytes signature)`.
pub fn erc3009_collector_data(valid_after: U256, valid_before: U256, salt: U256, signature: Bytes) -> Bytes {
    (valid_after, valid_before, salt, signature).abi_encode_params().into()
}

/// EIP-712 domain of the token (`name`, `version`, chain, token address).
pub fn token_domain(name: &str, version: &str, chain_id: u64, token: Address) -> alloy_sol_types::Eip712Domain {
    alloy_sol_types::Eip712Domain::new(
        Some(name.to_owned().into()),
        Some(version.to_owned().into()),
        Some(U256::from(chain_id)),
        Some(token),
        None,
    )
}

/// Committed solc output for one contract.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    /// Creation code, `0x` hex.
    pub bytecode: String,
    /// Runtime code, `0x` hex (immutables zeroed).
    pub deployed_bytecode: String,
    /// `astId → [{start, length}]` byte ranges of immutables in the runtime code.
    pub immutable_references: BTreeMap<String, Vec<ImmutableRef>>,
}

/// One immutable byte range.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct ImmutableRef {
    /// Byte offset.
    pub start: usize,
    /// Length in bytes.
    pub length: usize,
}

impl Artifact {
    fn parse(json: &str) -> Self {
        serde_json::from_str(json).expect("committed contract artifact is valid JSON")
    }

    /// Creation code bytes.
    ///
    /// # Panics
    ///
    /// Never for the committed artifacts (checked by tests).
    pub fn initcode(&self) -> Vec<u8> {
        alloy_primitives::hex::decode(&self.bytecode).expect("artifact bytecode is hex")
    }

    /// Runtime code bytes.
    ///
    /// # Panics
    ///
    /// Never for the committed artifacts (checked by tests).
    pub fn runtime(&self) -> Vec<u8> {
        alloy_primitives::hex::decode(&self.deployed_bytecode).expect("artifact deployedBytecode is hex")
    }

    /// The runtime code this contract has once deployed, with every immutable range
    /// filled from `immutables` (`astId → 32-byte value`). `None` when an immutable
    /// has no value or a range is out of bounds.
    pub fn expected_runtime(&self, immutables: &BTreeMap<String, B256>) -> Option<Vec<u8>> {
        let mut code = self.runtime();
        for (id, ranges) in &self.immutable_references {
            let value = immutables.get(id)?;
            for range in ranges {
                if range.length != 32 {
                    return None;
                }
                code.get_mut(range.start..range.start + range.length)?.copy_from_slice(value.as_slice());
            }
        }
        Some(code)
    }

    /// Whether `onchain` is exactly this contract's runtime code with the given
    /// immutable values. Nothing is masked: a contract compiled from the same
    /// source but deployed with other constructor values (a collector forwarding
    /// to another settlement contract, another EIP-712 name) does not match.
    pub fn matches_runtime(&self, onchain: &[u8], immutables: &BTreeMap<String, B256>) -> bool {
        self.expected_runtime(immutables).is_some_and(|expected| expected == onchain)
    }
}

/// Immutable AST ids of the committed build (`OpenZeppelin` `EIP712` in
/// `x402BatchSettlement`, `DepositCollector.x402BatchSettlement`).
mod immutable_ids {
    pub const CACHED_DOMAIN_SEPARATOR: &str = "4759";
    pub const CACHED_CHAIN_ID: &str = "4761";
    pub const CACHED_THIS: &str = "4763";
    pub const HASHED_NAME: &str = "4765";
    pub const HASHED_VERSION: &str = "4767";
    pub const NAME: &str = "4770";
    pub const VERSION: &str = "4773";
    pub const COLLECTOR_SETTLEMENT: &str = "9055";
}

/// `OpenZeppelin` `ShortString` of a string shorter than 32 bytes: the bytes
/// left-aligned, the length in the last byte.
fn short_string(value: &str) -> B256 {
    let mut word = [0u8; 32];
    word[..value.len()].copy_from_slice(value.as_bytes());
    word[31] = u8::try_from(value.len()).expect("short string");
    B256::from(word)
}

/// The immutables `x402BatchSettlement` holds at its canonical address on
/// `chain_id`: its EIP-712 domain.
pub fn batch_settlement_immutables(chain_id: u64) -> BTreeMap<String, B256> {
    use x402_batch_settlement::constants::{EIP712_DOMAIN_NAME, EIP712_DOMAIN_VERSION};
    let domain = eip712::domain(chain_id, BATCH_SETTLEMENT_ADDRESS);
    BTreeMap::from([
        (immutable_ids::CACHED_DOMAIN_SEPARATOR.to_owned(), domain.separator()),
        (immutable_ids::CACHED_CHAIN_ID.to_owned(), B256::from(U256::from(chain_id))),
        (immutable_ids::CACHED_THIS.to_owned(), BATCH_SETTLEMENT_ADDRESS.into_word()),
        (immutable_ids::HASHED_NAME.to_owned(), keccak256(EIP712_DOMAIN_NAME)),
        (immutable_ids::HASHED_VERSION.to_owned(), keccak256(EIP712_DOMAIN_VERSION)),
        (immutable_ids::NAME.to_owned(), short_string(EIP712_DOMAIN_NAME)),
        (immutable_ids::VERSION.to_owned(), short_string(EIP712_DOMAIN_VERSION)),
    ])
}

/// The only immutable of `ERC3009DepositCollector`: the settlement contract it
/// forwards to.
pub fn erc3009_collector_immutables() -> BTreeMap<String, B256> {
    BTreeMap::from([(immutable_ids::COLLECTOR_SETTLEMENT.to_owned(), BATCH_SETTLEMENT_ADDRESS.into_word())])
}

/// `x402BatchSettlement` artifact (`contracts/x402BatchSettlement.json`).
pub fn batch_settlement_artifact() -> Artifact {
    Artifact::parse(include_str!("../contracts/x402BatchSettlement.json"))
}

/// `ERC3009DepositCollector` artifact (`contracts/ERC3009DepositCollector.json`).
pub fn erc3009_collector_artifact() -> Artifact {
    Artifact::parse(include_str!("../contracts/ERC3009DepositCollector.json"))
}

/// `MockUSDC3009` creation code (without constructor arguments).
///
/// # Panics
///
/// Never for the committed artifact.
pub fn mock_usdc_initcode() -> Vec<u8> {
    alloy_primitives::hex::decode(include_str!("../contracts/MockUSDC3009.bin").trim())
        .expect("MockUSDC3009.bin is hex")
}

/// CREATE2 address through the deterministic deployer.
pub fn create2_address(salt: B256, initcode: &[u8]) -> Address {
    CREATE2_DEPLOYER.create2(salt, keccak256(initcode))
}

/// Collector creation code with its constructor argument (the settlement address).
pub fn erc3009_collector_initcode() -> Vec<u8> {
    let mut code = erc3009_collector_artifact().initcode();
    code.extend_from_slice(&BATCH_SETTLEMENT_ADDRESS.abi_encode());
    code
}

#[cfg(test)]
mod tests {
    use alloy_sol_types::{SolCall, SolEvent};
    use serde_json::Value;

    use super::*;

    #[test]
    fn canonical_create2_addresses() {
        let batch = batch_settlement_artifact().initcode();
        assert_eq!(
            keccak256(&batch),
            b256!("0xed07c0a1aeb6bd4b8e28932959d66e9f2c1a2f6ebb1fd3dc5f3fbcf8135850f6"),
            "batch initcode hash"
        );
        assert_eq!(create2_address(BATCH_SALT, &batch), BATCH_SETTLEMENT_ADDRESS);
        let collector = erc3009_collector_initcode();
        assert_eq!(
            keccak256(&collector),
            b256!("0x14c375650a0800e61520b3ce0973e3787496ec52064fee8a6a022dd4621a8022"),
            "collector initcode hash"
        );
        assert_eq!(create2_address(ERC3009_COLLECTOR_SALT, &collector), ERC3009_COLLECTOR_ADDRESS);
    }

    #[test]
    fn initcode_hex_files_match_json() {
        let batch = include_str!("../contracts/x402BatchSettlement.initcode.hex").trim();
        assert_eq!(batch, batch_settlement_artifact().bytecode);
        let collector = include_str!("../contracts/ERC3009DepositCollector.initcode.hex").trim();
        assert_eq!(collector, erc3009_collector_artifact().bytecode);
    }

    #[test]
    fn abi_matches_artifact() {
        let abi: Vec<Value> =
            serde_json::from_str(include_str!("../contracts/x402BatchSettlement.abi.json")).expect("abi json");
        let signature = |item: &Value| {
            fn ty(param: &Value) -> String {
                let raw = param["type"].as_str().unwrap();
                if let Some(rest) = raw.strip_prefix("tuple") {
                    let inner: Vec<String> = param["components"].as_array().unwrap().iter().map(ty).collect();
                    format!("({}){rest}", inner.join(","))
                } else {
                    raw.to_owned()
                }
            }
            let inputs: Vec<String> = item["inputs"].as_array().unwrap().iter().map(ty).collect();
            format!("{}({})", item["name"].as_str().unwrap(), inputs.join(","))
        };
        let find = |kind: &str, name: &str| {
            let item = abi.iter().find(|i| i["type"] == kind && i["name"] == name).unwrap_or_else(|| panic!("{name}"));
            signature(item)
        };
        for (name, sig) in [
            ("deposit", IBatchSettlement::depositCall::SIGNATURE),
            ("claimWithSignature", IBatchSettlement::claimWithSignatureCall::SIGNATURE),
            ("settle", IBatchSettlement::settleCall::SIGNATURE),
            ("channels", IBatchSettlement::channelsCall::SIGNATURE),
            ("pendingWithdrawals", IBatchSettlement::pendingWithdrawalsCall::SIGNATURE),
            ("refundNonce", IBatchSettlement::refundNonceCall::SIGNATURE),
            ("receivers", IBatchSettlement::receiversCall::SIGNATURE),
            ("getClaimBatchDigest", IBatchSettlement::getClaimBatchDigestCall::SIGNATURE),
            ("getChannelId", IBatchSettlement::getChannelIdCall::SIGNATURE),
        ] {
            assert_eq!(find("function", name), sig, "{name}");
        }
        for (name, sig) in [
            ("Deposited", IBatchSettlement::Deposited::SIGNATURE),
            ("Claimed", IBatchSettlement::Claimed::SIGNATURE),
            ("Settled", IBatchSettlement::Settled::SIGNATURE),
            ("WithdrawInitiated", IBatchSettlement::WithdrawInitiated::SIGNATURE),
            ("WithdrawFinalized", IBatchSettlement::WithdrawFinalized::SIGNATURE),
        ] {
            assert_eq!(find("event", name), sig, "{name}");
        }
    }

    #[test]
    fn claim_batch_type_string_matches_contract() {
        assert_eq!(
            ClaimBatch::eip712_encode_type(),
            "ClaimBatch(ClaimEntry[] claims)ClaimEntry(bytes32 channelId,uint128 maxClaimableAmount,uint128 totalClaimed)"
        );
    }

    #[test]
    fn immutable_values_cover_every_reference() {
        let keys = |m: &BTreeMap<String, B256>| m.keys().cloned().collect::<Vec<_>>();
        let refs = |a: &Artifact| a.immutable_references.keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys(&batch_settlement_immutables(1)), refs(&batch_settlement_artifact()));
        assert_eq!(keys(&erc3009_collector_immutables()), refs(&erc3009_collector_artifact()));
        assert_eq!(
            short_string("x402 Batch Settlement"),
            b256!("0x7834303220426174636820536574746c656d656e740000000000000000000015")
        );
    }

    #[test]
    fn runtime_check_covers_immutables() {
        let artifact = batch_settlement_artifact();
        let values = batch_settlement_immutables(31_337);
        let mut code = artifact.expected_runtime(&values).expect("expected runtime");
        assert!(artifact.matches_runtime(&code, &values));
        assert!(!artifact.matches_runtime(&code, &batch_settlement_immutables(1)), "another chain's domain");
        for ranges in artifact.immutable_references.values() {
            let mut patched = code.clone();
            patched[ranges[0].start] ^= 0x01;
            assert!(!artifact.matches_runtime(&patched, &values), "immutable byte is checked");
        }
        code[0] ^= 0xff;
        assert!(!artifact.matches_runtime(&code, &values), "code byte is checked");
        assert!(!artifact.matches_runtime(&code[1..], &values));
        // The zeroed committed runtime is not the deployed code.
        assert!(!artifact.matches_runtime(&artifact.runtime(), &values));

        let collector = erc3009_collector_artifact();
        let values = erc3009_collector_immutables();
        let code = collector.expected_runtime(&values).expect("collector runtime");
        assert!(collector.matches_runtime(&code, &values));
        let mut other = code;
        let first = collector.immutable_references.values().flatten().next().copied().expect("immutable");
        other[first.start + 31] ^= 0xee; // forwards to another settlement address
        assert!(!collector.matches_runtime(&other, &values));
    }
}
