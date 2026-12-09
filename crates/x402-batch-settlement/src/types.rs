//! Wire types of the `batch-settlement` scheme.
//!
//! These structs mirror the Go SDK structs field by field and use the same JSON
//! names (`types.go` in `mechanisms/evm/batch-settlement` and `types/v2.go` in the
//! SDK root, v2.33.0). Like the Go structs they keep addresses, amounts, hashes and
//! signatures as **strings**, so a payload survives a JSON round trip unchanged and
//! every malformed field becomes a typed [`VerifyError`] during verification
//! instead of an opaque deserialization failure.
//!
//! Unknown JSON fields are ignored, as `encoding/json` does.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{PayloadKind, VerifyError};

/// Deserializes a field that matters by **key presence**: any JSON value,
/// including `null`, becomes `Some`. Combined with `#[serde(default)]`, only an
/// absent key is `None`. This mirrors the Go server guards
/// `AbortIfUnexpectedPendingId` / `AbortIfUnexpectedCancel`
/// (`server/hooks.go:105-127`), which test `raw["pendingId"]` for presence.
///
/// # Errors
///
/// Never fails on valid JSON.
pub fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// Immutable channel configuration (`types.go:19-27`, `ChannelConfig`).
///
/// `channelId` is the EIP-712 hash of this struct under the batch-settlement domain,
/// see [`crate::eip712::channel_id`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelConfig {
    /// Client wallet that funds the channel.
    pub payer: String,
    /// EOA that signs vouchers, or the zero address for EIP-1271 verification via `payer`.
    pub payer_authorizer: String,
    /// Server payment destination.
    pub receiver: String,
    /// Address that authorizes claims and refunds.
    pub receiver_authorizer: String,
    /// ERC-20 token.
    pub token: String,
    /// Seconds before a timed withdrawal completes (`uint40` onchain).
    pub withdraw_delay: i64,
    /// `bytes32` salt, `0x`-prefixed hex.
    pub salt: String,
}

/// Cumulative-ceiling voucher (`types.go:89-94`, `BatchSettlementVoucherFields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherFields {
    /// `bytes32` channel id, `0x`-prefixed hex.
    pub channel_id: String,
    /// Cumulative ceiling, base-10 `uint128`.
    pub max_claimable_amount: String,
    /// 65-byte ECDSA signature `r || s || v`, `0x`-prefixed hex.
    pub signature: String,
}

/// ERC-3009 `ReceiveWithAuthorization` parameters of a deposit
/// (`types.go:55-61`, `BatchSettlementErc3009Authorization`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Erc3009Authorization {
    /// Unix seconds after which the authorization is valid.
    pub valid_after: String,
    /// Unix seconds before which the authorization is valid.
    pub valid_before: String,
    /// Per-deposit salt; the ERC-3009 nonce is `keccak256(abi.encode(channelId, salt))`.
    pub salt: String,
    /// Payer signature over `ReceiveWithAuthorization`.
    pub signature: String,
}

/// `{token, amount}` pair of a Permit2 authorization (`types.go:65-68`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Permit2TokenPermissions {
    /// ERC-20 token.
    pub token: String,
    /// Base-10 amount.
    pub amount: String,
}

/// Witness that binds a Permit2 transfer to a channel (`types.go:72-74`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Permit2Witness {
    /// `bytes32` channel id.
    pub channel_id: String,
}

/// Permit2 `PermitWitnessTransferFrom` authorization (`types.go:79-87`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Permit2Authorization {
    /// Token owner.
    pub from: String,
    /// Token and amount.
    pub permitted: Permit2TokenPermissions,
    /// Permit2 spender (the deposit collector).
    pub spender: String,
    /// Permit2 nonce, base-10 `uint256`.
    pub nonce: String,
    /// Deadline, Unix seconds.
    pub deadline: String,
    /// Channel binding.
    pub witness: Permit2Witness,
    /// Payer signature.
    pub signature: String,
}

/// Deposit transfer authorization: exactly one field is set
/// (`types.go:99-102`, `BatchSettlementDepositAuthorization`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DepositAuthorization {
    /// ERC-3009 path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erc3009_authorization: Option<Erc3009Authorization>,
    /// Permit2 path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit2_authorization: Option<Permit2Authorization>,
}

/// Deposit part of a deposit payload (`types.go:105-108`, `BatchSettlementDepositData`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DepositData {
    /// Deposit amount, base-10 `uint128`.
    pub amount: String,
    /// Token transfer authorization.
    pub authorization: DepositAuthorization,
}

/// `type: "deposit"` payload (`types.go:111-118`, `BatchSettlementDepositPayload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DepositPayload {
    /// Channel configuration.
    pub channel_config: ChannelConfig,
    /// Voucher for this request.
    pub voucher: VoucherFields,
    /// Deposit to fund (or top up) the channel.
    pub deposit: DepositData,
    /// Server-authored reservation id; a client must not send it. Any value,
    /// including JSON `null`, counts as present (see [`present`]).
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<Value>,
    /// Server-authored cancel flag; a client must not send it. Any value,
    /// including JSON `null`, counts as present (see [`present`]).
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub cancel: Option<Value>,
}

/// `type: "voucher"` payload (`types.go:121-127`, `BatchSettlementVoucherPayload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherPayload {
    /// Channel configuration.
    pub channel_config: ChannelConfig,
    /// Voucher for this request.
    pub voucher: VoucherFields,
    /// Server-authored reservation id; a client must not send it. Any value,
    /// including JSON `null`, counts as present (see [`present`]).
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<Value>,
    /// Server-authored cancel flag; a client must not send it. Any value,
    /// including JSON `null`, counts as present (see [`present`]).
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub cancel: Option<Value>,
}

/// `type: "refund"` payload (`types.go:131-138`, `BatchSettlementRefundPayload`).
///
/// Parsed for completeness; cooperative refunds are out of scope for R1 and the
/// verifier rejects them (see `docs/design.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefundPayload {
    /// Channel configuration.
    pub channel_config: ChannelConfig,
    /// Zero-charge voucher.
    pub voucher: VoucherFields,
    /// Optional partial refund amount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// Server-authored reservation id.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<Value>,
    /// Server-authored cancel flag.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub cancel: Option<Value>,
}

/// The scheme payload, discriminated by `type` like the Go `Is*Payload` guards
/// (`types.go:247-269`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
#[allow(clippy::large_enum_variant)] // mirrors the Go payload; boxing buys nothing at this size
pub enum BatchSettlementPayload {
    /// First request, or a top-up: deposit plus voucher.
    Deposit(DepositPayload),
    /// Subsequent request: voucher only.
    Voucher(VoucherPayload),
    /// Cooperative refund request.
    Refund(RefundPayload),
    /// Any other `type` value (for example the server-to-facilitator `claim` and
    /// `settle` actions). Never a valid client payment.
    #[serde(other)]
    Unknown,
}

impl BatchSettlementPayload {
    /// The payload kind, or `None` for [`BatchSettlementPayload::Unknown`].
    pub fn kind(&self) -> Option<PayloadKind> {
        match self {
            Self::Deposit(_) => Some(PayloadKind::Deposit),
            Self::Voucher(_) => Some(PayloadKind::Voucher),
            Self::Refund(_) => Some(PayloadKind::Refund),
            Self::Unknown => None,
        }
    }
}

/// x402 v2 payment requirements (`types/v2.go:39-47`, `PaymentRequirements`).
///
/// Like Go `encoding/json`, a missing field decodes to its zero value (`""`, `0`,
/// no `extra`); the checks in [`crate::verify_payment`] then reject what matters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PaymentRequirements {
    /// Must be `batch-settlement`.
    pub scheme: String,
    /// CAIP-2 network, `eip155:<chainId>`.
    pub network: String,
    /// ERC-20 token address.
    pub asset: String,
    /// Per-request maximum price, base-10 integer.
    pub amount: String,
    /// Receiver address.
    pub pay_to: String,
    /// Request timeout.
    pub max_timeout_seconds: i64,
    /// Scheme-specific fields (`receiverAuthorizer`, `withdrawDelay`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Map<String, Value>>,
}

impl PaymentRequirements {
    /// Returns `extra[key]`, if present.
    pub fn extra_field(&self, key: &str) -> Option<&Value> {
        self.extra.as_ref().and_then(|extra| extra.get(key))
    }
}

/// x402 v2 payment payload envelope (`types/v2.go:24-30`, `PaymentPayload`),
/// specialised to the batch-settlement scheme payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    /// Protocol version; [`crate::verify_payment`] accepts only `2`. A missing
    /// field decodes to `0`, as in Go.
    #[serde(default)]
    pub x402_version: u32,
    /// Scheme payload.
    pub payload: BatchSettlementPayload,
    /// The requirements the client accepted (zero value when missing, as in Go).
    #[serde(default)]
    pub accepted: PaymentRequirements,
    /// Optional resource description, passed through untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Value>,
    /// Optional extensions, passed through untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Map<String, Value>>,
}

impl PaymentPayload {
    /// Decodes a payment payload from JSON, mapping decoding failures to
    /// [`VerifyError::MalformedPayload`] with the Go reason for the payload `type`.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError::MalformedPayload`] when the value does not have the
    /// shape of a payment payload.
    pub fn from_json_value(value: Value) -> Result<Self, VerifyError> {
        let kind = value
            .get("payload")
            .and_then(|payload| payload.get("type"))
            .and_then(Value::as_str)
            .and_then(PayloadKind::from_type_tag);
        serde_json::from_value(value).map_err(|err| VerifyError::MalformedPayload { kind, detail: err.to_string() })
    }
}

impl PaymentRequirements {
    /// Decodes payment requirements from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError::MalformedRequirements`] when the value does not have the
    /// shape of payment requirements.
    pub fn from_json_value(value: Value) -> Result<Self, VerifyError> {
        serde_json::from_value(value).map_err(|err| VerifyError::MalformedRequirements(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn missing_envelope_fields_decode_to_zero_values() {
        let req = PaymentRequirements::from_json_value(json!({"scheme": "batch-settlement", "network": "eip155:1"}))
            .expect("decodes like Go");
        assert_eq!(req.max_timeout_seconds, 0);
        assert_eq!(req.amount, "");
        assert!(req.extra.is_none());

        let payment = PaymentPayload::from_json_value(json!({"payload": {"type": "claim"}})).expect("decodes like Go");
        assert_eq!(payment.x402_version, 0);
        assert_eq!(payment.accepted, PaymentRequirements::default());
    }

    #[test]
    fn server_fields_count_by_key_presence() {
        let config = json!({
            "payer": "0x", "payerAuthorizer": "0x", "receiver": "0x", "receiverAuthorizer": "0x",
            "token": "0x", "withdrawDelay": 900, "salt": "0x"
        });
        let voucher = json!({"channelId": "0x", "maxClaimableAmount": "1", "signature": "0x"});
        let decode = |extra: Value| {
            let mut payload = json!({"type": "voucher", "channelConfig": config, "voucher": voucher});
            payload.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            match serde_json::from_value::<BatchSettlementPayload>(payload).expect("decode") {
                BatchSettlementPayload::Voucher(v) => (v.pending_id, v.cancel),
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(decode(json!({})), (None, None));
        assert_eq!(decode(json!({"pendingId": null, "cancel": null})), (Some(Value::Null), Some(Value::Null)));
        assert_eq!(decode(json!({"pendingId": 5, "cancel": "yes"})), (Some(json!(5)), Some(json!("yes"))));
    }
}
