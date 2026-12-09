// Command vectorgen writes testdata/vectors.json: batch-settlement payloads signed
// by the official Go SDK (github.com/x402-foundation/x402/go/v2, see go.mod for the
// pinned version), invalid mutations of them, and stateful scenarios.
//
// Every voucher signature comes from the SDK client code (client.CreatePaymentPayload
// or client.SignVoucher) or from the SDK EIP-712 signer (evm signer SignTypedData)
// for the deliberately wrong-domain vectors. Keys are fixed, ECDSA signing is
// RFC 6979 deterministic, and the only non-deterministic client fields (the
// ERC-3009 deposit salt and validBefore) are pinned and re-signed below, so the
// output is byte-for-byte reproducible.
//
// For each payload vector the generator also runs the SDK's own stateless
// verification (facilitator.ValidateChannelConfig, facilitator.VerifyBatchedVoucherTypedData,
// server.AbortIfUnexpectedPendingId/Cancel, in facilitator order) and records the
// result as goStateless. Unless a vector declares a divergence, the generator
// fails if the expected Rust outcome disagrees with the Go verdict.
//
// Scenario steps are replayed through the official x402 resource server with the
// official self-managed batch-settlement server scheme (admission lock, channel
// storage, cumulative check, CommitVoucherCharge); only the facilitator is a
// stub that applies the onchain-state rules to the observed channel state (see
// goServer). Each step records the Go verdict as step.go, and the generator fails
// if it disagrees with the expected Rust outcome, unless the step declares a
// divergence or has no Go counterpart (goSkip, or a scenario with goServerSkip).
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	x402 "github.com/x402-foundation/x402/go/v2"
	"github.com/x402-foundation/x402/go/v2/mechanisms/evm"
	bs "github.com/x402-foundation/x402/go/v2/mechanisms/evm/batch-settlement"
	"github.com/x402-foundation/x402/go/v2/mechanisms/evm/batch-settlement/client"
	"github.com/x402-foundation/x402/go/v2/mechanisms/evm/batch-settlement/facilitator"
	"github.com/x402-foundation/x402/go/v2/mechanisms/evm/batch-settlement/server"
	evmsigners "github.com/x402-foundation/x402/go/v2/signers/evm"
	"github.com/x402-foundation/x402/go/v2/types"
)

const (
	sdkModule  = "github.com/x402-foundation/x402/go/v2"
	sdkVersion = "v2.33.0"

	networkAmoy        = "eip155:80002"
	networkBaseSepolia = "eip155:84532"

	// Circle USDC on Polygon Amoy and Base Sepolia. Only the address matters here.
	usdcAmoy        = "0x41E94Eb019C0762f9Bfcf9Fb1E58725BfB0e7582"
	usdcBaseSepolia = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"

	// Pinned ERC-3009 deposit fields (the client draws them from the clock and crypto/rand).
	pinnedValidBefore = "1893456000" // 2030-01-01T00:00:00Z
	pinnedDepositSalt = "0x00000000000000000000000000000000000000000000000000000000000000a1"
	// Pinned Permit2 deposit fields (the client draws them from crypto/rand and the clock).
	pinnedPermit2Nonce    = "161"
	pinnedPermit2Deadline = "1893456000"

	maxUint128 = "340282366920938463463374607431768211455"
)

// Fixed TEST-ONLY keys: the first five accounts of the public anvil/hardhat mnemonic.
var keys = []keyInfo{
	{Name: "payer", PrivateKey: "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"},
	{Name: "voucherSigner", PrivateKey: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"},
	{Name: "receiver", PrivateKey: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"},
	{Name: "receiverAuthorizer", PrivateKey: "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"},
	{Name: "attacker", PrivateKey: "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"},
}

type keyInfo struct {
	Name       string `json:"name"`
	PrivateKey string `json:"privateKey"`
	Address    string `json:"address"`
}

type outcome struct {
	Valid  bool   `json:"valid"`
	Kind   string `json:"kind,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Set for valid payload vectors.
	ChannelID          string `json:"channelId,omitempty"`
	VoucherDigest      string `json:"voucherDigest,omitempty"`
	Signer             string `json:"signer,omitempty"`
	Payer              string `json:"payer,omitempty"`
	MaxClaimableAmount string `json:"maxClaimableAmount,omitempty"`
}

type goVerdict struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason,omitempty"`
}

type payloadVector struct {
	Name           string                    `json:"name"`
	Description    string                    `json:"description"`
	Source         string                    `json:"source"`
	Requirements   types.PaymentRequirements `json:"requirements"`
	PaymentPayload json.RawMessage           `json:"paymentPayload"`
	Expected       outcome                   `json:"expected"`
	// Verdict of the Go SDK stateless checks; null when Go needs RPC to decide.
	GoStateless *goVerdict `json:"goStateless"`
	// Why the Rust verifier intentionally differs from goStateless.
	Divergence string `json:"divergence,omitempty"`
}

type stepExpect struct {
	Ok     bool   `json:"ok"`
	Kind   string `json:"kind,omitempty"`
	Reason string `json:"reason,omitempty"`
	// accept
	PreviousCeiling string `json:"previousCeiling,omitempty"`
	Ceiling         string `json:"ceiling,omitempty"`
	Increment       string `json:"increment,omitempty"`
	// charge
	ChargedCumulative string `json:"chargedCumulative,omitempty"`
}

type step struct {
	Op   string `json:"op"` // accept | charge | release | observe
	Note string `json:"note,omitempty"`
	// accept
	Payment      json.RawMessage            `json:"payment,omitempty"`
	Requirements *types.PaymentRequirements `json:"requirements,omitempty"`
	// charge, release: index of the accept step whose acceptance is charged or released
	AcceptStep *int   `json:"acceptStep,omitempty"`
	Amount     string `json:"amount,omitempty"`
	// observe
	Balance      string `json:"balance,omitempty"`
	TotalClaimed string `json:"totalClaimed,omitempty"`

	Expect stepExpect `json:"expect"`
	// Verdict of the official Go resource server for the same step (scenarios with
	// goServer = true), unless goSkip says why the step has no Go counterpart.
	Go     *stepVerdict `json:"go,omitempty"`
	GoSkip string       `json:"goSkip,omitempty"`
	// Why the Rust verifier intentionally differs from the Go verdict.
	Divergence string `json:"divergence,omitempty"`
}

type scenario struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	Network         string `json:"network"`
	CumulativeCheck string `json:"cumulativeCheck"` // exact | atLeast
	// Whether every step (except goSkip ones) was replayed through the official Go
	// resource server and its verdict recorded in step.go.
	GoServer     bool   `json:"goServer"`
	GoServerSkip string `json:"goServerSkip,omitempty"`
	Steps        []step `json:"steps"`
	FinalCeiling string `json:"finalCeiling"`
	FinalCharged string `json:"finalCharged"`
}

type vectorFile struct {
	Comment        string          `json:"comment"`
	SchemaVersion  int             `json:"schemaVersion"`
	GoSDK          string          `json:"goSdk"`
	Contract       string          `json:"contract"`
	DomainName     string          `json:"domainName"`
	DomainVersion  string          `json:"domainVersion"`
	Keys           []keyInfo       `json:"keys"`
	PayloadVectors []payloadVector `json:"payloadVectors"`
	Scenarios      []scenario      `json:"scenarios"`
}

// plainSigner exposes only evm.ClientEvmSigner, so the client never attempts RPC
// channel recovery (it type-asserts for ClientEvmSignerWithReadContract).
type plainSigner struct{ inner evm.ClientEvmSigner }

func (s plainSigner) Address() string { return s.inner.Address() }
func (s plainSigner) SignTypedData(ctx context.Context, d evm.TypedDataDomain, t map[string][]evm.TypedDataField, p string, m map[string]interface{}) ([]byte, error) {
	return s.inner.SignTypedData(ctx, d, t, p, m)
}

// addressOnly is a payer identity the generator cannot sign for (used to build a
// channel whose payer is a victim and whose voucher key is the attacker's).
type addressOnly string

func (a addressOnly) Address() string { return string(a) }
func (a addressOnly) SignTypedData(context.Context, evm.TypedDataDomain, map[string][]evm.TypedDataField, string, map[string]interface{}) ([]byte, error) {
	return nil, fmt.Errorf("addressOnly cannot sign")
}

var (
	ctx     = context.Background()
	signers = map[string]evm.ClientEvmSigner{}
	addr    = map[string]string{}
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	out := flag.String("out", "../../testdata/vectors.json", "output path")
	flag.Parse()

	for i := range keys {
		s := must(evmsigners.NewClientSignerFromPrivateKey(keys[i].PrivateKey))
		keys[i].Address = s.Address()
		signers[keys[i].Name] = plainSigner{s}
		addr[keys[i].Name] = s.Address()
	}

	file := vectorFile{
		Comment:        "Generated by tools/vectorgen (make vectors). Do not edit. Keys are public anvil test keys: TEST ONLY.",
		SchemaVersion:  2,
		GoSDK:          sdkModule + " " + sdkVersion,
		Contract:       bs.BatchSettlementAddress,
		DomainName:     bs.BatchSettlementDomain.Name,
		DomainVersion:  bs.BatchSettlementDomain.Version,
		Keys:           keys,
		PayloadVectors: payloadVectors(),
		Scenarios:      scenarios(),
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	check(enc.Encode(file))
	check(os.WriteFile(*out, buf.Bytes(), 0o644))
	fmt.Fprintf(os.Stderr, "wrote %s: %d payload vectors, %d scenarios\n", *out, len(file.PayloadVectors), len(file.Scenarios))
}

// ---------------------------------------------------------------------------
// Requirements and payload construction
// ---------------------------------------------------------------------------

func requirements(network, asset, amount string) types.PaymentRequirements {
	return types.PaymentRequirements{
		Scheme:            bs.SchemeBatched,
		Network:           network,
		Asset:             asset,
		Amount:            amount,
		PayTo:             addr["receiver"],
		MaxTimeoutSeconds: 300,
		Extra: map[string]interface{}{
			"receiverAuthorizer": addr["receiverAuthorizer"],
			"withdrawDelay":      900,
			"name":               "USDC",
			"version":            "2",
		},
	}
}

func amoyReq() types.PaymentRequirements { return requirements(networkAmoy, usdcAmoy, "1000") }

// funded seeds the client session so CreatePaymentPayload produces a voucher payload.
func funded(s *client.BatchSettlementEvmScheme, req types.PaymentRequirements, balance, charged string) {
	cfg := must(s.BuildChannelConfig(req))
	id := must(bs.ComputeChannelId(cfg, req.Network))
	check(storageOf(s).Set(id, &client.BatchSettlementClientContext{
		Balance:                 balance,
		ChargedCumulativeAmount: charged,
		TotalClaimed:            "0",
	}))
}

// The scheme does not expose its storage; keep a side table.
var storages = map[*client.BatchSettlementEvmScheme]client.ClientChannelStorage{}

func newSchemeWithStorage(payer evm.ClientEvmSigner, opts client.BatchSettlementEvmSchemeOptions) *client.BatchSettlementEvmScheme {
	st := client.NewInMemoryClientChannelStorage()
	opts.Storage = st
	s := client.NewBatchSettlementEvmScheme(payer, &opts)
	storages[s] = st
	return s
}

func storageOf(s *client.BatchSettlementEvmScheme) client.ClientChannelStorage {
	st, ok := storages[s]
	if !ok {
		panic("scheme created without newSchemeWithStorage")
	}
	return st
}

// create runs the official client and pins the non-deterministic deposit fields.
func create(s *client.BatchSettlementEvmScheme, payer evm.ClientEvmSigner, req types.PaymentRequirements) types.PaymentPayload {
	p := must(s.CreatePaymentPayload(ctx, req, x402.PaymentPayloadContext{}))
	p.Accepted = req
	if bs.IsDepositPayload(p.Payload) {
		dp := must(bs.DepositPayloadFromMap(p.Payload))
		if dp.Deposit.Authorization.Permit2Authorization != nil {
			pinPermit2Deposit(&p, payer, req)
		} else {
			pinDeposit(&p, payer, req)
		}
	}
	return p
}

// pinPermit2Deposit replaces the random Permit2 nonce and the clock-derived
// deadline with fixed values and re-signs PermitWitnessTransferFrom exactly as
// client/permit2.go does. The voucher signature is untouched.
func pinPermit2Deposit(p *types.PaymentPayload, payer evm.ClientEvmSigner, req types.PaymentRequirements) {
	dp := must(bs.DepositPayloadFromMap(p.Payload))
	auth := dp.Deposit.Authorization.Permit2Authorization
	chainID := must(evm.GetEvmChainId(req.Network))
	amount, _ := new(big.Int).SetString(dp.Deposit.Amount, 10)
	nonce, _ := new(big.Int).SetString(pinnedPermit2Nonce, 10)
	deadline, _ := new(big.Int).SetString(pinnedPermit2Deadline, 10)
	sig := must(payer.SignTypedData(ctx,
		evm.TypedDataDomain{Name: bs.Permit2DomainName, ChainID: chainID, VerifyingContract: bs.Permit2Address},
		map[string][]evm.TypedDataField{
			"EIP712Domain": {
				{Name: "name", Type: "string"},
				{Name: "chainId", Type: "uint256"},
				{Name: "verifyingContract", Type: "address"},
			},
			"PermitWitnessTransferFrom": bs.BatchPermit2WitnessTypes["PermitWitnessTransferFrom"],
			"TokenPermissions":          bs.BatchPermit2WitnessTypes["TokenPermissions"],
			"DepositWitness":            bs.BatchPermit2WitnessTypes["DepositWitness"],
		},
		"PermitWitnessTransferFrom",
		map[string]interface{}{
			"permitted": map[string]interface{}{"token": auth.Permitted.Token, "amount": amount},
			"spender":   auth.Spender,
			"nonce":     nonce,
			"deadline":  deadline,
			"witness":   map[string]interface{}{"channelId": must(evm.HexToBytes(auth.Witness.ChannelId))},
		}))
	auth.Nonce = pinnedPermit2Nonce
	auth.Deadline = pinnedPermit2Deadline
	auth.Signature = evm.BytesToHex(sig)
	p.Payload = dp.ToMap()
}

// pinDeposit replaces the random ERC-3009 salt and the clock-derived validBefore
// with fixed values and re-signs ReceiveWithAuthorization exactly as
// client/eip3009.go does. The voucher signature is untouched.
func pinDeposit(p *types.PaymentPayload, payer evm.ClientEvmSigner, req types.PaymentRequirements) {
	dp := must(bs.DepositPayloadFromMap(p.Payload))
	auth := dp.Deposit.Authorization.Erc3009Authorization
	if auth == nil {
		panic("expected an ERC-3009 deposit")
	}
	chainID := must(evm.GetEvmChainId(req.Network))
	nonce := must(bs.BuildErc3009DepositNonce(dp.Voucher.ChannelId, pinnedDepositSalt))
	value, _ := new(big.Int).SetString(dp.Deposit.Amount, 10)
	validBefore, _ := new(big.Int).SetString(pinnedValidBefore, 10)
	sig := must(payer.SignTypedData(ctx,
		evm.TypedDataDomain{
			Name:              req.Extra["name"].(string),
			Version:           req.Extra["version"].(string),
			ChainID:           chainID,
			VerifyingContract: req.Asset,
		},
		map[string][]evm.TypedDataField{
			"EIP712Domain": {
				{Name: "name", Type: "string"},
				{Name: "version", Type: "string"},
				{Name: "chainId", Type: "uint256"},
				{Name: "verifyingContract", Type: "address"},
			},
			"ReceiveWithAuthorization": bs.ReceiveAuthorizationTypes["ReceiveWithAuthorization"],
		},
		"ReceiveWithAuthorization",
		map[string]interface{}{
			"from":        payer.Address(),
			"to":          bs.ERC3009DepositCollectorAddress,
			"value":       value,
			"validAfter":  big.NewInt(0),
			"validBefore": validBefore,
			"nonce":       must(evm.HexToBytes(nonce)),
		}))
	auth.ValidBefore = pinnedValidBefore
	auth.Salt = pinnedDepositSalt
	auth.Signature = evm.BytesToHex(sig)
	p.Payload = dp.ToMap()
}

// respond feeds a successful payment response into the official client, which
// advances its local chargedCumulativeAmount (and balance, for deposits).
func respond(s *client.BatchSettlementEvmScheme, p types.PaymentPayload, req types.PaymentRequirements, charged string) {
	must(s.OnPaymentResponse(ctx, x402.PaymentResponseContext{
		PaymentPayload: p,
		Requirements:   req,
		SettleResponse: &x402.SettleResponse{
			Success: true,
			Network: x402.Network(req.Network),
			Extra:   map[string]interface{}{"chargedAmount": charged},
		},
	}))
}

// signedVoucher builds a voucher payload for an explicit ceiling with the
// client's own signing function (client.SignVoucher).
func signedVoucher(voucherKey string, cfg bs.ChannelConfig, network, maxClaimable string, req types.PaymentRequirements) types.PaymentPayload {
	id := strings.ToLower(must(bs.ComputeChannelId(cfg, network)))
	v := must(client.SignVoucher(ctx, signers[voucherKey], id, maxClaimable, network))
	vp := &bs.BatchSettlementVoucherPayload{Type: "voucher", ChannelConfig: cfg, Voucher: *v}
	return types.PaymentPayload{X402Version: 2, Payload: vp.ToMap(), Accepted: req}
}

func defaultConfig(req types.PaymentRequirements) bs.ChannelConfig {
	return must(newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"}).BuildChannelConfig(req))
}

// ---------------------------------------------------------------------------
// Go stateless oracle
// ---------------------------------------------------------------------------

// goStateless runs the SDK's offline checks in facilitator order. It returns nil
// when Go would need RPC to decide (EIP-1271 voucher, facilitator-managed mode).
func goStateless(p types.PaymentPayload, req types.PaymentRequirements) *goVerdict {
	fail := func(reason string) *goVerdict { return &goVerdict{Valid: false, Reason: reason} }
	// facilitator.go:162-285 (SDK root): version dispatch before anything else.
	// Version 1 goes to the v1 mechanism table, where batch-settlement is not
	// registered; no vector uses it.
	switch p.X402Version {
	case 2:
	case 1:
		return nil
	default:
		return fail(x402.ErrInvalidVersion)
	}
	// facilitator/scheme.go:214-226
	if p.Accepted.Scheme != bs.SchemeBatched || req.Scheme != bs.SchemeBatched {
		return fail(facilitator.ErrInvalidScheme)
	}
	if p.Accepted.Network != req.Network {
		return fail(facilitator.ErrNetworkMismatch)
	}
	if req.Extra != nil && req.Extra["voucherManager"] == bs.VoucherManagerFacilitator {
		return nil
	}
	data := p.Payload
	// server/hooks.go:104-125 (resource server, before the facilitator call)
	if abort := server.AbortIfUnexpectedPendingId(data); abort != nil {
		return fail(abort.Reason)
	}
	if abort := server.AbortIfUnexpectedCancel(data); abort != nil {
		return fail(abort.Reason)
	}

	var (
		cfg     bs.ChannelConfig
		voucher bs.BatchSettlementVoucherFields
		deposit *bs.BatchSettlementDepositPayload
		badKind string
	)
	switch {
	case bs.IsDepositPayload(data):
		dp, err := bs.DepositPayloadFromMap(data)
		if err != nil {
			return fail(facilitator.ErrInvalidDepositPayload)
		}
		cfg, voucher, deposit, badKind = dp.ChannelConfig, dp.Voucher, dp, facilitator.ErrInvalidDepositPayload
	case bs.IsVoucherPayload(data):
		vp, err := bs.VoucherPayloadFromMap(data)
		if err != nil {
			return fail(facilitator.ErrInvalidVoucherPayload)
		}
		cfg, voucher, badKind = vp.ChannelConfig, vp.Voucher, facilitator.ErrInvalidVoucherPayload
	case bs.IsRefundPayload(data):
		rp, err := bs.RefundPayloadFromMap(data)
		if err != nil {
			return fail(facilitator.ErrInvalidRefundPayload)
		}
		cfg, voucher, badKind = rp.ChannelConfig, rp.Voucher, ""
	default:
		return fail(facilitator.ErrInvalidPayload)
	}

	if err := facilitator.ValidateChannelConfig(cfg, voucher.ChannelId, req); err != nil {
		return fail(verifyReason(err))
	}
	// facilitator/utils.go:332-342 parseRequirementsAmount (unexported; same rule).
	if badKind != "" && !isDigits(req.Amount) {
		return fail(badKind)
	}
	if deposit != nil {
		// facilitator/deposit.go:218-221 and 241-262.
		amount, ok := new(big.Int).SetString(deposit.Deposit.Amount, 10)
		if !ok || amount.Sign() <= 0 {
			return fail(facilitator.ErrInvalidDepositPayload)
		}
		method := bs.AssetTransferMethodEip3009
		if m, ok := req.Extra["assetTransferMethod"].(string); ok && m != "" {
			method = bs.AssetTransferMethod(m)
		} else if deposit.Deposit.Authorization.Permit2Authorization != nil {
			method = bs.AssetTransferMethodPermit2
		}
		switch {
		case method == bs.AssetTransferMethodEip3009 && deposit.Deposit.Authorization.Erc3009Authorization == nil:
			return fail(facilitator.ErrErc3009AuthorizationRequired)
		case method == bs.AssetTransferMethodPermit2 && deposit.Deposit.Authorization.Permit2Authorization == nil:
			return fail(facilitator.ErrPermit2AuthorizationRequired)
		}
	}
	if cfg.PayerAuthorizer == "" || common.HexToAddress(cfg.PayerAuthorizer) == (common.Address{}) {
		return nil // EIP-1271 path: needs eth_getCode
	}
	chainID := must(evm.GetEvmChainId(req.Network))
	// The facilitator signer is only used on the EIP-1271 path, excluded above.
	ok, err := facilitator.VerifyBatchedVoucherTypedData(ctx, nil, voucher.ChannelId, voucher.MaxClaimableAmount,
		cfg.PayerAuthorizer, cfg.Payer, voucher.Signature, chainID)
	if err != nil || !ok {
		return fail(facilitator.ErrVoucherSignatureInvalid)
	}
	return &goVerdict{Valid: true}
}

func verifyReason(err error) string {
	var ve *x402.VerifyError
	if e, ok := err.(*x402.VerifyError); ok {
		ve = e
	}
	if ve == nil {
		panic(fmt.Sprintf("unexpected error type %T: %v", err, err))
	}
	return ve.InvalidReason
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Payload vectors
// ---------------------------------------------------------------------------

type vecSpec struct {
	name, description, source string
	req                       types.PaymentRequirements
	payment                   types.PaymentPayload
	kind, reason              string // empty for valid
	divergence                string
}

func buildVector(v vecSpec) payloadVector {
	// Go sees the wire form: JSON numbers become float64, null stays a present key.
	verdict := goStateless(clone(v.payment), cloneReq(v.req))
	exp := outcome{Valid: v.kind == "", Kind: v.kind, Reason: v.reason}
	if exp.Valid {
		vp := voucherOf(v.payment)
		cfg := configOf(v.payment)
		exp.ChannelID = must(bs.ComputeChannelId(cfg, v.req.Network))
		exp.VoucherDigest = "0x" + hex.EncodeToString(digestOf(v.payment, v.req.Network))
		exp.Signer = common.HexToAddress(cfg.PayerAuthorizer).Hex()
		exp.Payer = common.HexToAddress(cfg.Payer).Hex()
		exp.MaxClaimableAmount = vp.MaxClaimableAmount
	}
	if v.divergence == "" {
		if verdict == nil {
			panic(v.name + ": Go cannot decide offline; declare a divergence")
		}
		if verdict.Valid != exp.Valid || verdict.Reason != exp.Reason {
			panic(fmt.Sprintf("%s: expected (%v %q) but Go says (%v %q)", v.name, exp.Valid, exp.Reason, verdict.Valid, verdict.Reason))
		}
	} else if verdict != nil && verdict.Valid == exp.Valid && verdict.Reason == exp.Reason {
		panic(v.name + ": declared divergence but Go agrees")
	}
	return payloadVector{
		Name:           v.name,
		Description:    v.description,
		Source:         v.source,
		Requirements:   v.req,
		PaymentPayload: rawJSON(v.payment),
		Expected:       exp,
		GoStateless:    verdict,
		Divergence:     v.divergence,
	}
}

// digestOf is the EIP-712 voucher digest of p's voucher on network.
func digestOf(p types.PaymentPayload, network string) []byte {
	vp := voucherOf(p)
	chainID := must(evm.GetEvmChainId(network))
	maxClaimable, _ := new(big.Int).SetString(vp.MaxClaimableAmount, 10)
	digest := must(evm.HashEIP712TypedData(bs.GetBatchSettlementEip712Domain(chainID), bs.VoucherTypes, "Voucher",
		map[string]interface{}{"channelId": must(evm.HexToBytes(vp.ChannelId)), "maxClaimableAmount": maxClaimable}))
	return digest[:]
}

// assertRecovers checks that a (possibly high-s) 27/28 signature recovers to want,
// i.e. that a mutation is a malleation and not a different signer.
func assertRecovers(digest, sig []byte, want string) {
	raw := append([]byte{}, sig...)
	raw[64] -= 27
	pub := must(crypto.Ecrecover(digest, raw))
	if got := common.BytesToAddress(crypto.Keccak256(pub[1:])[12:]).Hex(); got != want {
		panic(fmt.Sprintf("malleated signature recovers to %s, want %s", got, want))
	}
}

func voucherOf(p types.PaymentPayload) bs.BatchSettlementVoucherFields {
	return bs.VoucherFieldsFromMap(p.Payload["voucher"].(map[string]interface{}))
}

func configOf(p types.PaymentPayload) bs.ChannelConfig {
	return must(bs.ChannelConfigFromMap(p.Payload["channelConfig"].(map[string]interface{})))
}

func rawJSON(v interface{}) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	check(enc.Encode(v))
	return json.RawMessage(bytes.TrimSpace(buf.Bytes()))
}

// clone deep-copies a payment payload through JSON (numbers become float64, as
// they would after an HTTP round trip).
func clone(p types.PaymentPayload) types.PaymentPayload {
	var out types.PaymentPayload
	check(json.Unmarshal(rawJSON(p), &out))
	return out
}

func cloneReq(r types.PaymentRequirements) types.PaymentRequirements {
	var out types.PaymentRequirements
	check(json.Unmarshal(rawJSON(r), &out))
	return out
}

func voucherMap(p types.PaymentPayload) map[string]interface{} {
	return p.Payload["voucher"].(map[string]interface{})
}

func configMap(p types.PaymentPayload) map[string]interface{} {
	return p.Payload["channelConfig"].(map[string]interface{})
}

// mutate returns a copy of p with fn applied to its scheme payload.
func mutate(p types.PaymentPayload, fn func(types.PaymentPayload)) types.PaymentPayload {
	c := clone(p)
	fn(c)
	return c
}

func setSig(p types.PaymentPayload, fn func([]byte) []byte) {
	vm := voucherMap(p)
	sig := must(evm.HexToBytes(vm["signature"].(string)))
	vm["signature"] = evm.BytesToHex(fn(sig))
}

func payloadVectors() []payloadVector {
	req := amoyReq()

	// Official client, fresh channel: deposit + voucher (ERC-3009 fields pinned).
	fresh := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	deposit := create(fresh, signers["payer"], req)

	// Official client, funded channel: voucher-only payload.
	sess := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	funded(sess, req, "5000", "2000")
	voucher := create(sess, signers["payer"], req) // maxClaimable = 2000 + 1000

	// Delegated voucher signer on Base Sepolia.
	baseReq := requirements(networkBaseSepolia, usdcBaseSepolia, "250")
	deleg := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "1", VoucherSigner: signers["voucherSigner"]})
	funded(deleg, baseReq, "100000", "750")
	delegated := create(deleg, signers["payer"], baseReq)

	// Non-default salt, withdrawDelay 3600, lowercase payTo / asset / receiverAuthorizer.
	lowerReq := amoyReq()
	lowerReq.PayTo = strings.ToLower(lowerReq.PayTo)
	lowerReq.Asset = strings.ToLower(lowerReq.Asset)
	lowerReq.Extra["receiverAuthorizer"] = strings.ToLower(addr["receiverAuthorizer"])
	lowerReq.Extra["withdrawDelay"] = 3600
	salted := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0x5a17"})
	funded(salted, lowerReq, "5000", "0")
	saltedVoucher := create(salted, signers["payer"], lowerReq)

	// Zero payerAuthorizer: EIP-1271 path.
	zeroAuth := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0", PayerAuthorizer: "0x0000000000000000000000000000000000000000"})
	funded(zeroAuth, req, "5000", "0")
	zeroAuthVoucher := create(zeroAuth, signers["payer"], req)

	// Withdraw delay below the minimum, accepted by the client from the 402.
	shortReq := amoyReq()
	shortReq.Extra["withdrawDelay"] = 899
	short := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	funded(short, shortReq, "5000", "0")
	shortVoucher := create(short, signers["payer"], shortReq)

	// Withdraw delay above the maximum, accepted by the client from the 402.
	longReq := amoyReq()
	longReq.Extra["withdrawDelay"] = 2592001
	long := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	funded(long, longReq, "5000", "0")
	longVoucher := create(long, signers["payer"], longReq)

	// Permit2 deposit on a fresh channel (assetTransferMethod = permit2).
	permit2Req := amoyReq()
	permit2Req.Extra["assetTransferMethod"] = "permit2"
	permit2Client := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	permit2Deposit := create(permit2Client, signers["payer"], permit2Req)
	if must(bs.DepositPayloadFromMap(permit2Deposit.Payload)).Deposit.Authorization.Permit2Authorization == nil {
		panic("expected a Permit2 deposit")
	}

	// Facilitator-managed 402 with a server refund key packed into the salt.
	managedReq := amoyReq()
	managedReq.Extra["voucherManager"] = bs.VoucherManagerFacilitator
	managedReq.Extra["refundAuthorizer"] = addr["receiver"]
	managed := newSchemeWithStorage(signers["payer"], client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	funded(managed, managedReq, "5000", "0")
	managedVoucher := create(managed, signers["payer"], managedReq)

	cfg := configOf(voucher)
	chainAmoy := must(evm.GetEvmChainId(networkAmoy))
	channelID := voucherOf(voucher).ChannelId

	customDomain := func(name, version string, chainID *big.Int, contract string) types.PaymentPayload {
		sig := must(signers["payer"].SignTypedData(ctx,
			evm.TypedDataDomain{Name: name, Version: version, ChainID: chainID, VerifyingContract: contract},
			map[string][]evm.TypedDataField{
				"EIP712Domain": {
					{Name: "name", Type: "string"},
					{Name: "version", Type: "string"},
					{Name: "chainId", Type: "uint256"},
					{Name: "verifyingContract", Type: "address"},
				},
				"Voucher": bs.VoucherTypes["Voucher"],
			},
			"Voucher",
			map[string]interface{}{"channelId": must(evm.HexToBytes(channelID)), "maxClaimableAmount": big.NewInt(3000)}))
		return mutate(voucher, func(p types.PaymentPayload) { voucherMap(p)["signature"] = evm.BytesToHex(sig) })
	}

	n := crypto.S256().Params().N
	withDelay := func(raw string) types.PaymentRequirements {
		r := cloneReq(req)
		r.Extra["withdrawDelay"] = json.Number(raw)
		return r
	}
	depositAmount := func(amount string) types.PaymentPayload {
		return mutate(deposit, func(p types.PaymentPayload) { p.Payload["deposit"].(map[string]interface{})["amount"] = amount })
	}
	specs := []vecSpec{
		{name: "valid/deposit-fresh-channel", source: "client.CreatePaymentPayload",
			description: "First request on a fresh channel: ERC-3009 deposit plus voucher, maxClaimableAmount = amount.",
			req:         req, payment: deposit},
		{name: "valid/voucher-funded-channel", source: "client.CreatePaymentPayload",
			description: "Voucher on a funded channel: maxClaimableAmount = chargedCumulativeAmount (2000) + amount (1000).",
			req:         req, payment: voucher},
		{name: "valid/delegated-voucher-signer-base-sepolia", source: "client.CreatePaymentPayload",
			description: "VoucherSigner option: payerAuthorizer is a dedicated EOA distinct from the payer; Base Sepolia domain.",
			req:         baseReq, payment: delegated},
		{name: "valid/salt-and-case-insensitive-addresses", source: "client.CreatePaymentPayload",
			description: "Non-zero salt, withdrawDelay 3600, and lowercase payTo/asset/receiverAuthorizer in the requirements (Go compares addresses case-insensitively).",
			req:         lowerReq, payment: saltedVoucher},
		{name: "valid/uppercase-channel-id-hex", source: "mutation",
			description: "channelId hex digits in upper case; the 0x prefix stays lowercase. Go accepts it (EqualFold).",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				vm := voucherMap(p)
				vm["channelId"] = "0x" + strings.ToUpper(vm["channelId"].(string)[2:])
			})},
		{name: "valid/uppercase-signature-hex", source: "mutation",
			description: "Signature hex digits in upper case.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				vm := voucherMap(p)
				vm["signature"] = "0x" + strings.ToUpper(vm["signature"].(string)[2:])
			})},
		{name: "valid/max-claimable-uint128-max", source: "client.SignVoucher",
			description: "maxClaimableAmount = 2^128 - 1, the largest uint128 (stateless boundary; no balance can back it).",
			req:         req, payment: signedVoucher("payer", cfg, networkAmoy, maxUint128, req)},
		{name: "valid/deposit-permit2", source: "client.CreatePaymentPayload",
			description: "First request with assetTransferMethod = permit2: Permit2 PermitWitnessTransferFrom deposit plus voucher (nonce and deadline pinned). The Permit2 signature itself is out of scope.",
			req:         permit2Req, payment: permit2Deposit},
		{name: "valid/withdraw-delay-requirement-float", source: "mutation",
			description: "extra.withdrawDelay written as 900.0. Go decodes JSON numbers as float64 and compares int(v).",
			req:         withDelay("900.0"), payment: voucher},
		{name: "valid/withdraw-delay-requirement-exponent", source: "mutation",
			description: "extra.withdrawDelay written as 9e2.",
			req:         withDelay("9e2"), payment: voucher},
		{name: "valid/withdraw-delay-requirement-fraction-truncated", source: "mutation",
			description: "extra.withdrawDelay 900.7: Go int(v) truncates to 900.",
			req:         withDelay("900.7"), payment: voucher},

		// --- signature ---
		{name: "invalid/signature-r-not-on-curve", source: "mutation", kind: "signature_recovery_failed", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "One bit of r flipped; the new r is not the x-coordinate of a curve point, so recovery fails.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { setSig(p, func(b []byte) []byte { b[5] ^= 0x01; return b }) })},
		{name: "invalid/signature-high-s-malleated", source: "mutation", kind: "non_canonical_signature", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "s replaced by n - s and v flipped: the same signer recovers, but the contract (OZ ECDSA) rejects high-s.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				setSig(p, func(b []byte) []byte {
					s := new(big.Int).SetBytes(b[32:64])
					new(big.Int).Sub(n, s).FillBytes(b[32:64])
					b[64] = 55 - b[64] // 27 <-> 28
					assertRecovers(digestOf(voucher, networkAmoy), b, addr["payer"])
					return b
				})
			})},
		{name: "invalid/signature-s-zero", source: "mutation", kind: "signature_recovery_failed", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "s = 0.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				setSig(p, func(b []byte) []byte {
					for i := 32; i < 64; i++ {
						b[i] = 0
					}
					return b
				})
			})},
		{name: "invalid/signature-r-equals-n", source: "mutation", kind: "signature_recovery_failed", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "r = n, the secp256k1 group order (r must be below n).",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				setSig(p, func(b []byte) []byte { n.FillBytes(b[:32]); return b })
			})},
		{name: "invalid/signature-v-0", source: "mutation", kind: "invalid_recovery_id", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "v as raw recovery id (0/1) instead of 27/28.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { setSig(p, func(b []byte) []byte { b[64] -= 27; return b }) })},
		{name: "invalid/signature-v-29", source: "mutation", kind: "invalid_recovery_id", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "v = 29.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { setSig(p, func(b []byte) []byte { b[64] = 29; return b }) })},
		{name: "invalid/signature-truncated-64-bytes", source: "mutation", kind: "malformed_signature", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "64-byte (EIP-2098 length) signature.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { setSig(p, func(b []byte) []byte { return b[:64] }) })},
		{name: "invalid/signature-66-bytes", source: "mutation", kind: "malformed_signature", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Trailing byte appended.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { setSig(p, func(b []byte) []byte { return append(b, 0) }) })},
		{name: "invalid/signature-not-hex", source: "mutation", kind: "malformed_signature", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Signature is not hex.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { voucherMap(p)["signature"] = "0xzz" })},
		{name: "invalid/signature-missing-0x-prefix", source: "mutation", kind: "malformed_signature", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Signature hex without the 0x prefix.",
			divergence:  "Go evm.HexToBytes strips an optional 0x and accepts this; the Rust verifier requires the 0x prefix the Go client always emits.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				vm := voucherMap(p)
				vm["signature"] = vm["signature"].(string)[2:]
			})},
		{name: "invalid/signed-by-payer-not-authorizer", source: "client.SignVoucher", kind: "signer_mismatch", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Delegated channel (payerAuthorizer = voucherSigner) but the voucher is signed by the payer key.",
			req:         baseReq, payment: func() types.PaymentPayload {
				dc := configOf(delegated)
				p := signedVoucher("payer", dc, networkBaseSepolia, voucherOf(delegated).MaxClaimableAmount, baseReq)
				return p
			}()},
		{name: "invalid/wrong-domain-verifying-contract", source: "evm.ClientSigner.SignTypedData", kind: "signer_mismatch", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Voucher signed under a different verifyingContract (the ERC-3009 collector address).",
			req:         req, payment: customDomain(bs.BatchSettlementDomain.Name, bs.BatchSettlementDomain.Version, chainAmoy, bs.ERC3009DepositCollectorAddress)},
		{name: "invalid/wrong-domain-chain-id", source: "evm.ClientSigner.SignTypedData", kind: "signer_mismatch", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Voucher signed with chainId 84532 for an Amoy (80002) channel.",
			req:         req, payment: customDomain(bs.BatchSettlementDomain.Name, bs.BatchSettlementDomain.Version, big.NewInt(84532), bs.BatchSettlementAddress)},
		{name: "invalid/wrong-domain-name", source: "evm.ClientSigner.SignTypedData", kind: "signer_mismatch", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Voucher signed with domain name \"x402 Batch Settlement \" (trailing space).",
			req:         req, payment: customDomain("x402 Batch Settlement ", bs.BatchSettlementDomain.Version, chainAmoy, bs.BatchSettlementAddress)},
		{name: "invalid/wrong-domain-version", source: "evm.ClientSigner.SignTypedData", kind: "signer_mismatch", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "Voucher signed with domain version \"2\".",
			req:         req, payment: customDomain(bs.BatchSettlementDomain.Name, "2", chainAmoy, bs.BatchSettlementAddress)},
		{name: "invalid/zero-payer-authorizer", source: "client.CreatePaymentPayload", kind: "payer_authorizer_zero", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "payerAuthorizer = 0x0 selects EIP-1271 verification against the payer.",
			divergence:  "Go calls eth_getCode(payer) and verifies through ERC-1271 or ECDSA; R1 has no RPC and rejects the payload.",
			req:         req, payment: zeroAuthVoucher},

		// --- amount ---
		{name: "invalid/max-claimable-tampered", source: "mutation", kind: "signer_mismatch", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "maxClaimableAmount raised by one after signing.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { voucherMap(p)["maxClaimableAmount"] = "3001" })},
		{name: "invalid/max-claimable-not-decimal", source: "mutation", kind: "malformed_max_claimable", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "maxClaimableAmount is hex.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { voucherMap(p)["maxClaimableAmount"] = "0xbb8" })},
		{name: "invalid/max-claimable-overflows-uint128", source: "mutation", kind: "malformed_max_claimable", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "maxClaimableAmount = 2^128.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				voucherMap(p)["maxClaimableAmount"] = new(big.Int).Lsh(big.NewInt(1), 128).String()
			})},
		{name: "invalid/max-claimable-leading-zero", source: "mutation", kind: "malformed_max_claimable", reason: facilitator.ErrVoucherSignatureInvalid,
			description: "maxClaimableAmount \"03000\": same number, non-canonical text.",
			divergence:  "Go big.Int.SetString accepts leading zeros, so the signature still verifies; the Rust verifier only accepts canonical decimal strings.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { voucherMap(p)["maxClaimableAmount"] = "03000" })},
		{name: "invalid/requirements-amount-negative", source: "mutation", kind: "invalid_requirements_amount", reason: facilitator.ErrInvalidVoucherPayload,
			description: "requirements.amount = \"-1\" (server-supplied, untrusted).",
			req:         func() types.PaymentRequirements { r := cloneReq(req); r.Amount = "-1"; return r }(), payment: voucher},
		{name: "invalid/requirements-amount-deposit-non-numeric", source: "mutation", kind: "invalid_requirements_amount", reason: facilitator.ErrInvalidDepositPayload,
			description: "requirements.amount = \"1e3\" on a deposit payload.",
			req:         func() types.PaymentRequirements { r := cloneReq(req); r.Amount = "1e3"; return r }(), payment: deposit},
		{name: "invalid/deposit-amount-zero", source: "mutation", kind: "invalid_deposit_amount", reason: facilitator.ErrInvalidDepositPayload,
			description: "deposit.amount = \"0\".",
			req:         req, payment: mutate(deposit, func(p types.PaymentPayload) { p.Payload["deposit"].(map[string]interface{})["amount"] = "0" })},
		{name: "invalid/deposit-amount-plus-sign", source: "mutation", kind: "invalid_deposit_amount", reason: facilitator.ErrInvalidDepositPayload,
			description: "deposit.amount \"+5000\".",
			divergence:  "Go big.Int.SetString accepts a leading +; the Rust verifier only accepts canonical decimal strings, which is all the Go client emits.",
			req:         req, payment: depositAmount("+5000")},
		{name: "invalid/deposit-amount-leading-zero", source: "mutation", kind: "invalid_deposit_amount", reason: facilitator.ErrInvalidDepositPayload,
			description: "deposit.amount \"05000\".",
			divergence:  "Go big.Int.SetString accepts leading zeros; the Rust verifier only accepts canonical decimal strings, which is all the Go client emits.",
			req:         req, payment: depositAmount("05000")},
		{name: "invalid/deposit-permit2-method-without-permit2-authorization", source: "mutation", kind: "invalid_deposit_authorization", reason: facilitator.ErrPermit2AuthorizationRequired,
			description: "extra.assetTransferMethod = permit2 but the deposit carries only an ERC-3009 authorization.",
			req:         permit2Req, payment: deposit},
		{name: "invalid/deposit-both-authorizations", source: "mutation", kind: "ambiguous_deposit_authorization", reason: facilitator.ErrInvalidDepositPayload,
			description: "Deposit carrying both erc3009Authorization and permit2Authorization, no assetTransferMethod in extra.",
			divergence:  "Go resolves the method (Permit2, because it is present) and only requires that authorization; the spec allows exactly one (scheme_batch_settlement_evm.md:154), so the Rust verifier rejects the payload as malformed.",
			req:         req, payment: mutate(deposit, func(p types.PaymentPayload) {
				auth := p.Payload["deposit"].(map[string]interface{})["authorization"].(map[string]interface{})
				auth["permit2Authorization"] = clone(permit2Deposit).Payload["deposit"].(map[string]interface{})["authorization"].(map[string]interface{})["permit2Authorization"]
			})},
		{name: "invalid/deposit-missing-erc3009-authorization", source: "mutation", kind: "invalid_deposit_authorization", reason: facilitator.ErrErc3009AuthorizationRequired,
			description: "Deposit without any transfer authorization.",
			req:         req, payment: mutate(deposit, func(p types.PaymentPayload) {
				p.Payload["deposit"].(map[string]interface{})["authorization"] = map[string]interface{}{}
			})},

		// --- channel binding ---
		{name: "invalid/channel-id-nibble-changed", source: "mutation", kind: "channel_id_mismatch", reason: facilitator.ErrChannelIdMismatch,
			description: "Last hex digit of channelId changed.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				vm := voucherMap(p)
				id := vm["channelId"].(string)
				last := "0"
				if strings.HasSuffix(id, "0") {
					last = "1"
				}
				vm["channelId"] = id[:len(id)-1] + last
			})},
		{name: "invalid/channel-id-not-canonical", source: "mutation", kind: "invalid_channel_id", reason: bs.ErrInvalidChannelId,
			description: "channelId with a 0X prefix.",
			divergence:  "The Go facilitator compares with EqualFold (passes) and then fails hex decoding in the signature check (voucher_signature); the Go resource server rejects the id earlier, in BeforeVerify (AbortIfChannelUnbound, batch-settlement utils.go:122-125), with channel_id_invalid, which is what the Rust verifier returns.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				vm := voucherMap(p)
				vm["channelId"] = "0X" + vm["channelId"].(string)[2:]
			})},
		{name: "invalid/channel-id-short", source: "mutation", kind: "invalid_channel_id", reason: bs.ErrInvalidChannelId,
			description: "channelId with 63 hex digits.",
			divergence:  "The Go facilitator (ValidateChannelConfig) reports channel_id_mismatch; the Go resource server rejects the id earlier, in BeforeVerify (AbortIfChannelUnbound, batch-settlement utils.go:122-125), with channel_id_invalid, which is what the Rust verifier returns.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				vm := voucherMap(p)
				id := vm["channelId"].(string)
				vm["channelId"] = id[:len(id)-1]
			})},
		{name: "invalid/config-salt-changed", source: "mutation", kind: "channel_id_mismatch", reason: facilitator.ErrChannelIdMismatch,
			description: "channelConfig.salt changed: the config no longer hashes to channelId.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) {
				configMap(p)["salt"] = "0x0000000000000000000000000000000000000000000000000000000000000001"
			})},
		{name: "invalid/config-payer-changed", source: "mutation", kind: "channel_id_mismatch", reason: facilitator.ErrChannelIdMismatch,
			description: "channelConfig.payer swapped for the attacker: the config no longer hashes to channelId.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { configMap(p)["payer"] = addr["attacker"] })},
		{name: "invalid/config-short-salt", source: "mutation", kind: "channel_id_mismatch", reason: facilitator.ErrChannelIdMismatch,
			description: "channelConfig.salt \"0x0\": Go left-pads it to the same bytes32 and accepts.",
			divergence:  "Go hexToBytes32 left-pads short salts; the Rust verifier requires the canonical 32-byte form the client emits.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { configMap(p)["salt"] = "0x0" })},
		{name: "invalid/cross-chain-replay", source: "client.CreatePaymentPayload", kind: "channel_id_mismatch", reason: facilitator.ErrChannelIdMismatch,
			description: "Amoy payload presented to a Base Sepolia verifier with Base Sepolia requirements (same addresses): the channel id is chain-bound.",
			req: func() types.PaymentRequirements {
				r := cloneReq(req)
				r.Network = networkBaseSepolia
				return r
			}(), payment: func() types.PaymentPayload { p := clone(voucher); p.Accepted.Network = networkBaseSepolia; return p }()},
		{name: "invalid/receiver-mismatch", source: "mutation", kind: "receiver_mismatch", reason: facilitator.ErrReceiverMismatch,
			description: "requirements.payTo differs from channelConfig.receiver.",
			req:         func() types.PaymentRequirements { r := cloneReq(req); r.PayTo = addr["attacker"]; return r }(), payment: voucher},
		{name: "invalid/token-mismatch", source: "mutation", kind: "token_mismatch", reason: facilitator.ErrTokenMismatch,
			description: "requirements.asset differs from channelConfig.token.",
			req:         func() types.PaymentRequirements { r := cloneReq(req); r.Asset = usdcBaseSepolia; return r }(), payment: voucher},
		{name: "invalid/receiver-authorizer-mismatch", source: "mutation", kind: "receiver_authorizer_mismatch", reason: facilitator.ErrReceiverAuthorizerMismatch,
			description: "extra.receiverAuthorizer differs from channelConfig.receiverAuthorizer.",
			req: func() types.PaymentRequirements {
				r := cloneReq(req)
				r.Extra["receiverAuthorizer"] = addr["attacker"]
				return r
			}(), payment: voucher},
		{name: "invalid/receiver-authorizer-missing", source: "mutation", kind: "receiver_authorizer_mismatch", reason: facilitator.ErrReceiverAuthorizerMismatch,
			description: "extra.receiverAuthorizer absent.",
			req: func() types.PaymentRequirements {
				r := cloneReq(req)
				delete(r.Extra, "receiverAuthorizer")
				return r
			}(), payment: voucher},
		{name: "invalid/withdraw-delay-mismatch", source: "mutation", kind: "withdraw_delay_mismatch", reason: facilitator.ErrWithdrawDelayMismatch,
			description: "extra.withdrawDelay 1800, channel committed 900.",
			req: func() types.PaymentRequirements {
				r := cloneReq(req)
				r.Extra["withdrawDelay"] = 1800
				return r
			}(), payment: voucher},
		{name: "invalid/withdraw-delay-below-minimum", source: "client.CreatePaymentPayload", kind: "withdraw_delay_out_of_range", reason: facilitator.ErrWithdrawDelayOutOfRange,
			description: "Client built a channel with withdrawDelay 899 (< 900) from the 402.",
			req:         shortReq, payment: shortVoucher},
		{name: "invalid/withdraw-delay-above-maximum", source: "client.CreatePaymentPayload", kind: "withdraw_delay_out_of_range", reason: facilitator.ErrWithdrawDelayOutOfRange,
			description: "Client built a channel with withdrawDelay 2592001 (> 30 days) from the 402.",
			req:         longReq, payment: longVoucher},
		{name: "invalid/withdraw-delay-requirement-float-mismatch", source: "mutation", kind: "withdraw_delay_mismatch", reason: facilitator.ErrWithdrawDelayMismatch,
			description: "extra.withdrawDelay 1800.0 (float form), channel committed 900.",
			req:         withDelay("1800.0"), payment: voucher},

		// --- envelope ---
		{name: "invalid/x402-version-3", source: "mutation", kind: "unsupported_version", reason: x402.ErrInvalidVersion,
			description: "x402Version = 3.",
			req:         req, payment: func() types.PaymentPayload { p := clone(voucher); p.X402Version = 3; return p }()},
		{name: "invalid/scheme-exact", source: "mutation", kind: "invalid_scheme", reason: facilitator.ErrInvalidScheme,
			description: "accepted.scheme = exact.",
			req:         req, payment: func() types.PaymentPayload { p := clone(voucher); p.Accepted.Scheme = "exact"; return p }()},
		{name: "invalid/accepted-network-mismatch", source: "mutation", kind: "network_mismatch", reason: facilitator.ErrNetworkMismatch,
			description: "accepted.network differs from requirements.network.",
			req:         req, payment: func() types.PaymentPayload { p := clone(voucher); p.Accepted.Network = networkBaseSepolia; return p }()},
		{name: "invalid/payload-type-claim", source: "mutation", kind: "unsupported_payload_type", reason: facilitator.ErrInvalidPayload,
			description: "type = claim (a server-to-facilitator settle action, never a client payment).",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["type"] = "claim" })},
		{name: "invalid/payload-type-refund", source: "mutation", kind: "unsupported_payload_type", reason: facilitator.ErrInvalidPayload,
			description: "type = refund: cooperative refunds are out of scope for R1.",
			divergence:  "Go verifies refund vouchers (zero-charge); R1 rejects refund payloads.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["type"] = "refund" })},
		{name: "invalid/client-supplied-pending-id", source: "mutation", kind: "unexpected_pending_id", reason: bs.ErrUnexpectedPendingId,
			description: "Client sent the server-authored pendingId.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["pendingId"] = "0x01" })},
		{name: "invalid/client-supplied-cancel", source: "mutation", kind: "unexpected_cancel", reason: bs.ErrUnexpectedCancel,
			description: "Client sent the server-authored cancel flag.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["cancel"] = true })},
		{name: "invalid/client-supplied-pending-id-null", source: "mutation", kind: "unexpected_pending_id", reason: bs.ErrUnexpectedPendingId,
			description: "pendingId present with value null: Go rejects on key presence.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["pendingId"] = nil })},
		{name: "invalid/client-supplied-pending-id-number", source: "mutation", kind: "unexpected_pending_id", reason: bs.ErrUnexpectedPendingId,
			description: "pendingId present with a non-string value.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["pendingId"] = 123 })},
		{name: "invalid/client-supplied-cancel-null", source: "mutation", kind: "unexpected_cancel", reason: bs.ErrUnexpectedCancel,
			description: "cancel present with value null: Go rejects on key presence.",
			req:         req, payment: mutate(voucher, func(p types.PaymentPayload) { p.Payload["cancel"] = nil })},
		{name: "invalid/facilitator-managed-mode", source: "client.CreatePaymentPayload", kind: "unsupported_voucher_manager", reason: bs.ErrVoucherStoreModeMismatch,
			description: "402 with voucherManager = facilitator (refundAuthorizer packed into the salt).",
			divergence:  "Go routes this to the facilitator voucher store; the R1 verifier is self-managed only.",
			req:         managedReq, payment: managedVoucher},
	}

	// Sanity: the funded-channel voucher is the one the mutations start from.
	if cfg.Salt != "0x0000000000000000000000000000000000000000000000000000000000000000" || voucherOf(voucher).MaxClaimableAmount != "3000" {
		panic("unexpected base voucher")
	}

	out := make([]payloadVector, 0, len(specs))
	for _, s := range specs {
		out = append(out, buildVector(s))
	}
	return out
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

type builder struct {
	sc scenario
	gs *goServer // nil when the scenario has no Go counterpart
}

func newBuilder(sc scenario, withGoServer bool) *builder {
	b := &builder{sc: sc}
	if withGoServer {
		b.gs = newGoServer()
		b.sc.GoServer = true
	}
	return b
}

// record appends a step, runs it through the Go server when the scenario has one,
// and fails generation when Go disagrees with the expected Rust outcome without a
// declared divergence.
func (b *builder) record(st step, goRun func() *stepVerdict) int {
	idx := len(b.sc.Steps)
	if b.gs != nil && st.GoSkip == "" {
		st.Go = goRun()
		want := stepVerdict{Ok: st.Expect.Ok, Reason: st.Expect.Reason, ChargedCumulative: st.Expect.ChargedCumulative}
		agrees := st.Go.Ok == want.Ok && st.Go.Reason == want.Reason && st.Go.ChargedCumulative == want.ChargedCumulative
		switch {
		case st.Divergence == "" && !agrees:
			panic(fmt.Sprintf("%s#%d (%s): expected %+v but the Go server says %+v", b.sc.Name, idx, st.Note, want, *st.Go))
		case st.Divergence != "" && agrees:
			panic(fmt.Sprintf("%s#%d (%s): declared divergence but the Go server agrees", b.sc.Name, idx, st.Note))
		}
	}
	b.sc.Steps = append(b.sc.Steps, st)
	return idx
}

func (b *builder) accept(note string, p types.PaymentPayload, req types.PaymentRequirements, exp stepExpect, opts ...stepOpt) int {
	r := req
	st := step{Op: "accept", Note: note, Payment: rawJSON(p), Requirements: &r, Expect: exp}
	for _, o := range opts {
		o(&st)
	}
	idx := len(b.sc.Steps)
	return b.record(st, func() *stepVerdict { return b.gs.accept(idx, p, req) })
}

func (b *builder) charge(note string, acceptStep int, amount string, exp stepExpect, opts ...stepOpt) {
	i := acceptStep
	st := step{Op: "charge", Note: note, AcceptStep: &i, Amount: amount, Expect: exp}
	for _, o := range opts {
		o(&st)
	}
	b.record(st, func() *stepVerdict { return b.gs.charge(acceptStep, amount) })
}

func (b *builder) release(note string, acceptStep int, exp stepExpect) {
	i := acceptStep
	b.record(step{Op: "release", Note: note, AcceptStep: &i, Expect: exp}, func() *stepVerdict { return b.gs.release(acceptStep) })
}

func (b *builder) observe(note, channelID, balance, totalClaimed string) {
	st := step{Op: "observe", Note: note, Balance: balance, TotalClaimed: totalClaimed, Expect: stepExpect{Ok: true}}
	b.record(st, func() *stepVerdict { b.gs.observe(channelID, balance, totalClaimed); return &stepVerdict{Ok: true} })
}

type stepOpt func(*step)

// rustOnly marks a step that exercises a Rust API with no Go counterpart; it is
// not run through the Go server.
func rustOnly(why string) stepOpt { return func(s *step) { s.GoSkip = why } }

func ok(prev, ceiling, inc string) stepExpect {
	return stepExpect{Ok: true, PreviousCeiling: prev, Ceiling: ceiling, Increment: inc}
}

func charged(cum string) stepExpect { return stepExpect{Ok: true, ChargedCumulative: cum} }

func rejected(kind, reason string) stepExpect {
	return stepExpect{Ok: false, Kind: kind, Reason: reason}
}

func scenarios() []scenario {
	return []scenario{goClientSession(), onchainBounds(), unfundedAttackerChannel(), atLeastPolicy()}
}

func channelIDOf(p types.PaymentPayload) string { return strings.ToLower(voucherOf(p).ChannelId) }

// goClientSession drives the official client through a session with dynamic
// pricing, a zero-charge request, a released request, a top-up deposit, replays
// and a request that arrives while another one is in flight.
func goClientSession() scenario {
	req := amoyReq()
	payer := signers["payer"]
	s := newSchemeWithStorage(payer, client.BatchSettlementEvmSchemeOptions{Salt: "0"})
	b := newBuilder(scenario{
		Name:            "go-client-session",
		Description:     "Payloads produced in order by client.CreatePaymentPayload; the client state advances through client.OnPaymentResponse with the charges below.",
		Network:         networkAmoy,
		CumulativeCheck: "exact",
	}, true)

	next := func(charge string) types.PaymentPayload {
		p := create(s, payer, req)
		respond(s, p, req, charge)
		return p
	}
	p1 := next("1000") // deposit 5000, C=1000
	p2 := next("700")  // C=2000
	p3 := next("1000") // C=2700
	p4 := next("0")    // C=3700
	p5 := next("1000") // C=3700 again: previous request was charged 0
	p6 := next("1000") // C=4700 (served twice: the first attempt is released)
	p7 := next("300")  // C=5700 > balance 5000: top-up deposit

	if !bs.IsDepositPayload(p1.Payload) || !bs.IsDepositPayload(p7.Payload) || !bs.IsVoucherPayload(p6.Payload) {
		panic("unexpected client payload types")
	}
	if !bytes.Equal(rawJSON(p4.Payload), rawJSON(p5.Payload)) {
		panic("expected the client to re-sign an identical voucher after a zero charge")
	}
	topUp := p7.Payload["deposit"].(map[string]interface{})["amount"].(string)
	id := channelIDOf(p1)

	b.observe("fresh channel: channels(channelId) is empty", id, "0", "0")
	a1 := b.accept("deposit, C=1000", p1, req, ok("0", "1000", "1000"))
	b.accept("next voucher C=2000 arrives while the deposit request is in flight", p2, req, rejected("channel_busy", bs.ErrChannelBusy))
	b.charge("charge 1000", a1, "1000", charged("1000"))
	b.charge("second commit of the same acceptance", a1, "0", rejected("stale_acceptance", bs.ErrCumulativeAmountMismatch),
		rustOnly("commit_charge is idempotency-guarded per acceptance; Go settles each settle call afresh"))
	b.observe("deposit 5000 confirmed onchain", id, "5000", "0")
	a2 := b.accept("voucher, C=2000", p2, req, ok("1000", "2000", "1000"))
	b.accept("voucher C=2700 arrives while C=2000 is in flight", p3, req, rejected("channel_busy", bs.ErrChannelBusy))
	b.charge("charge above the price", a2, "1001", rejected("charge_exceeds_price", invalidSettlementOverride))
	b.charge("dynamic price: charge 700", a2, "700", charged("1700"))
	a3 := b.accept("voucher, C=2700", p3, req, ok("2000", "2700", "700"))
	b.charge("charge 1000", a3, "1000", charged("2700"))
	b.accept("stale voucher C=2000 replayed", p2, req, rejected("ceiling_decreased", bs.ErrCumulativeAmountMismatch))
	b.accept("current voucher C=2700 replayed", p3, req, rejected("replay", bs.ErrCumulativeAmountMismatch))
	b.accept("deposit C=1000 replayed", p1, req, rejected("ceiling_decreased", bs.ErrCumulativeAmountMismatch))
	a4 := b.accept("voucher, C=3700", p4, req, ok("2700", "3700", "1000"))
	b.charge("request served for free: charge 0", a4, "0", charged("2700"))
	a5 := b.accept("identical voucher C=3700 re-presented after a zero charge", p5, req, ok("3700", "3700", "0"))
	b.charge("stale acceptance a4", a4, "1000", rejected("stale_acceptance", bs.ErrCumulativeAmountMismatch),
		rustOnly("commits are bound to an Acceptance; Go settles by payload, and a4 and a5 are the same payload"))
	b.charge("charge 1000", a5, "1000", charged("3700"))
	b.accept("C=3700 replayed once more", p5, req, rejected("replay", bs.ErrCumulativeAmountMismatch))
	a6 := b.accept("voucher, C=4700", p6, req, ok("3700", "4700", "1000"))
	b.release("handler failed: release without charging", a6, stepExpect{Ok: true})
	a6b := b.accept("same voucher C=4700 re-presented after the release", p6, req, ok("4700", "4700", "0"))
	b.charge("charge 1000", a6b, "1000", charged("4700"))
	a7 := b.accept("top-up deposit, C=5700 <= 5000 + "+topUp, p7, req, ok("4700", "5700", "1000"))
	b.charge("charge 300", a7, "300", charged("5000"))
	b.sc.FinalCeiling = "5700"
	b.sc.FinalCharged = "5000"
	return b.sc
}

// onchainBounds checks balance and totalClaimed bounds with explicit ceilings
// signed by client.SignVoucher.
func onchainBounds() scenario {
	req := amoyReq()
	cfg := defaultConfig(req)
	v := func(c string) types.PaymentPayload { return signedVoucher("payer", cfg, networkAmoy, c, req) }
	id := channelIDOf(v("1"))
	b := newBuilder(scenario{
		Name:            "onchain-bounds",
		Description:     "Ceilings checked against observed onchain balance and totalClaimed (Go facilitator order: not_found, below_claimed, exceeds_balance). Without an observation the verifier fails closed.",
		Network:         networkAmoy,
		CumulativeCheck: "exact",
	}, true)
	b.accept("no onchain state observed yet", v("1000"), req, rejected("channel_state_unknown", bs.ErrVerificationStateUnavailable))
	b.observe("channel drained", id, "0", "0")
	b.accept("zero balance", v("1000"), req, rejected("channel_not_found", facilitator.ErrChannelNotFound))
	b.observe("1500 deposited, 1000 claimed by an earlier session", id, "1500", "1000")
	b.accept("C equals totalClaimed", v("1000"), req, rejected("ceiling_below_claimed", bs.ErrCumulativeBelowClaimed))
	b.accept("C below totalClaimed + price", v("1999"), req, rejected("ceiling_below_claimed", bs.ErrCumulativeBelowClaimed))
	b.accept("C above balance", v("2000"), req, rejected("ceiling_exceeds_balance", bs.ErrCumulativeExceedsBalance))
	b.observe("top-up to 5000", id, "5000", "1000")
	a := b.accept("C = charged (1000, raised to totalClaimed) + price", v("2000"), req, ok("1000", "2000", "1000"))
	b.charge("charge 1000", a, "1000", charged("2000"))
	b.accept("cumulative mismatch: C skips ahead", v("4000"), req, rejected("cumulative_amount_mismatch", bs.ErrCumulativeAmountMismatch))
	b.sc.FinalCeiling = "2000"
	b.sc.FinalCharged = "2000"
	return b.sc
}

// unfundedAttackerChannel: a valid signature is not a payment guarantee. The
// attacker commits its own key as payerAuthorizer of a channel whose payer is the
// victim; nobody funded it.
func unfundedAttackerChannel() scenario {
	req := amoyReq()
	s := newSchemeWithStorage(addressOnly(addr["payer"]), client.BatchSettlementEvmSchemeOptions{Salt: "0x666", VoucherSigner: signers["attacker"]})
	funded(s, req, "1000000", "0")
	p := create(s, signers["attacker"], req)
	if got := configOf(p); got.PayerAuthorizer != addr["attacker"] || got.Payer != addr["payer"] {
		panic("unexpected attacker channel config")
	}
	b := newBuilder(scenario{
		Name:            "unfunded-attacker-channel",
		Description:     "Channel with payer = victim and payerAuthorizer = attacker. Signature and binding are valid; only the onchain balance shows that nothing backs it.",
		Network:         networkAmoy,
		CumulativeCheck: "exact",
	}, true)
	b.accept("attacker voucher before any onchain read", p, req, rejected("channel_state_unknown", bs.ErrVerificationStateUnavailable))
	b.observe("channels(channelId) returns balance 0", channelIDOf(p), "0", "0")
	b.accept("attacker voucher", p, req, rejected("channel_not_found", facilitator.ErrChannelNotFound))
	b.sc.FinalCeiling = "0"
	b.sc.FinalCharged = "0"
	return b.sc
}

// atLeastPolicy shows the relaxed watermark for non-SDK clients. The Go server
// only implements the exact rule, so this scenario has no Go counterpart.
func atLeastPolicy() scenario {
	req := amoyReq()
	cfg := defaultConfig(req)
	v := func(c string) types.PaymentPayload { return signedVoucher("payer", cfg, networkAmoy, c, req) }
	b := newBuilder(scenario{
		Name:            "at-least-policy",
		Description:     "CumulativeCheck::AtLeast: over-authorizing vouchers are accepted; the ceiling still never decreases, and one voucher never serves two requests at once.",
		Network:         networkAmoy,
		CumulativeCheck: "atLeast",
		GoServerSkip:    "CumulativeCheck::AtLeast has no Go counterpart: the Go server only implements maxClaimableAmount == charged + price.",
	}, false)
	b.observe("channel funded with 1000000", channelIDOf(v("1")), "1000000", "0")
	a1 := b.accept("C=5000 for a 1000 request", v("5000"), req, ok("0", "5000", "5000"))
	b.charge("charge 1000", a1, "1000", charged("1000"))
	a2 := b.accept("same voucher again still covers charged + price", v("5000"), req, ok("5000", "5000", "0"))
	b.accept("same voucher again while the previous acceptance is uncommitted", v("5000"), req, rejected("channel_busy", bs.ErrChannelBusy))
	b.charge("charge 1000", a2, "1000", charged("2000"))
	b.accept("lower ceiling", v("4000"), req, rejected("ceiling_decreased", bs.ErrCumulativeAmountMismatch))
	a3 := b.accept("C=5000 again, 2000 + 1000 <= 5000", v("5000"), req, ok("5000", "5000", "0"))
	b.charge("charge 1000", a3, "1000", charged("3000"))
	a4 := b.accept("C=5000 again, 3000 + 1000 <= 5000", v("5000"), req, ok("5000", "5000", "0"))
	b.accept("C=5000 again while the previous acceptance is uncommitted", v("5000"), req, rejected("channel_busy", bs.ErrChannelBusy))
	b.accept("C=5001 while the previous acceptance is uncommitted", v("5001"), req, rejected("channel_busy", bs.ErrChannelBusy))
	b.release("previous request failed: release it", a4, stepExpect{Ok: true})
	b.release("release twice", a4, rejected("stale_acceptance", bs.ErrCumulativeAmountMismatch))
	b.accept("C=5001: one unit over the high-water mark", v("5001"), req, ok("5000", "5001", "1"))
	b.sc.FinalCeiling = "5001"
	b.sc.FinalCharged = "3000"
	return b.sc
}

// ---------------------------------------------------------------------------
// Go server oracle for scenarios
// ---------------------------------------------------------------------------

// invalidSettlementOverride is the x402 core reason for a settle override above
// the authorized amount (server.go ResolveSettlementOverrideAmount; the literal
// is not exported).
const invalidSettlementOverride = "invalid_settlement_override"

// goServer runs scenario steps through the official x402 resource server
// (x402.Newx402ResourceServer) with the official self-managed batch-settlement
// server scheme (server.NewBatchSettlementEvmScheme: admission lock, channel
// storage, cumulative check, CommitVoucherCharge), both in memory. Only the
// facilitator is a stub, because the real one needs an RPC node:
// stubFacilitator applies the facilitator's onchain-state rules
// (facilitator/voucher.go:149-171, facilitator/deposit.go:339-353) to the
// channel state the scenario observed.
//
// Step mapping: accept = VerifyPayment, charge = SettlePayment with an amount
// override, release = the handler_failed cancellation, observe = the stub's
// onchain state.
type goServer struct {
	rs       resourceServer
	scheme   *server.BatchSettlementEvmScheme
	fac      *stubFacilitator
	payloads map[int]types.PaymentPayload
	reqs     map[int]types.PaymentRequirements
}

// resourceServer is the part of the (unexported) x402 resource server type used here.
type resourceServer interface {
	VerifyPayment(context.Context, types.PaymentPayload, types.PaymentRequirements) (*x402.VerifyResponse, error)
	SettlePayment(context.Context, types.PaymentPayload, types.PaymentRequirements, *x402.SettlementOverrides) (*x402.SettleResponse, error)
	CreatePaymentCancellationDispatcher(context.Context, types.PaymentPayload, types.PaymentRequirements) *x402.PaymentCancellationDispatcher
}

type stepVerdict struct {
	Ok                bool   `json:"ok"`
	Reason            string `json:"reason,omitempty"`
	ChargedCumulative string `json:"chargedCumulative,omitempty"`
}

func newGoServer() *goServer {
	scheme := server.NewBatchSettlementEvmScheme(addr["receiver"], nil)
	fac := &stubFacilitator{chain: map[string]bs.ChannelState{}}
	rs := x402.Newx402ResourceServer(x402.WithFacilitatorClient(fac), x402.WithSchemeServer(networkAmoy, scheme))
	check(rs.Initialize(ctx))
	return &goServer{rs: rs, scheme: scheme, fac: fac, payloads: map[int]types.PaymentPayload{}, reqs: map[int]types.PaymentRequirements{}}
}

func (g *goServer) accept(idx int, p types.PaymentPayload, req types.PaymentRequirements) *stepVerdict {
	// The resource server sees the wire form.
	wire, wireReq := clone(p), cloneReq(req)
	g.payloads[idx], g.reqs[idx] = wire, wireReq
	if _, err := g.rs.VerifyPayment(ctx, wire, wireReq); err != nil {
		return &stepVerdict{Ok: false, Reason: verifyReason(err)}
	}
	return &stepVerdict{Ok: true}
}

func (g *goServer) charge(acceptStep int, amount string) *stepVerdict {
	p, req := g.payloads[acceptStep], g.reqs[acceptStep]
	resp, err := g.rs.SettlePayment(ctx, p, req, &x402.SettlementOverrides{Amount: amount})
	if err != nil {
		var se *x402.SettleError
		if !errors.As(err, &se) {
			panic(fmt.Sprintf("unexpected settle error %T: %v", err, err))
		}
		return &stepVerdict{Ok: false, Reason: se.ErrorReason}
	}
	if !resp.Success {
		return &stepVerdict{Ok: false, Reason: resp.ErrorReason}
	}
	session := must(g.scheme.GetStorage().Get(ctx, channelIDOf(p)))
	return &stepVerdict{Ok: true, ChargedCumulative: session.ChargedCumulativeAmount}
}

func (g *goServer) release(acceptStep int) *stepVerdict {
	g.rs.CreatePaymentCancellationDispatcher(ctx, g.payloads[acceptStep], g.reqs[acceptStep]).
		Cancel(x402.VerifiedPaymentCancelOptions{Reason: x402.CancellationReasonHandlerFailed})
	return &stepVerdict{Ok: true}
}

func (g *goServer) observe(channelID, balance, totalClaimed string) {
	g.fac.chain[channelID] = bs.ChannelState{Balance: bigInt(balance), TotalClaimed: bigInt(totalClaimed), RefundNonce: new(big.Int)}
}

func bigInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad integer " + s)
	}
	return v
}

// stubFacilitator answers /verify and /settle from observed channel state.
// Stateless checks (channel binding, signatures) already ran in the server's
// BeforeVerify hook and are covered by the payload vectors.
type stubFacilitator struct {
	chain map[string]bs.ChannelState // lowercase channel id -> onchain state
}

func (f *stubFacilitator) GetSupported(context.Context) (x402.SupportedResponse, error) {
	return x402.SupportedResponse{Kinds: []x402.SupportedKind{{
		X402Version: 2,
		Scheme:      bs.SchemeBatched,
		Network:     networkAmoy,
		Extra:       map[string]interface{}{"receiverAuthorizer": addr["receiverAuthorizer"], "withdrawDelay": 900},
	}}}, nil
}

func decodeWire(payloadBytes, requirementsBytes []byte) (types.PaymentPayload, types.PaymentRequirements) {
	var p types.PaymentPayload
	var r types.PaymentRequirements
	check(json.Unmarshal(payloadBytes, &p))
	check(json.Unmarshal(requirementsBytes, &r))
	return p, r
}

func (f *stubFacilitator) Verify(_ context.Context, payloadBytes, requirementsBytes []byte) (*x402.VerifyResponse, error) {
	p, req := decodeWire(payloadBytes, requirementsBytes)
	cfg, voucher := configOf(p), voucherOf(p)
	id := strings.ToLower(voucher.ChannelId)
	state, observed := f.chain[id]
	if !observed {
		// The onchain read gave nothing usable: a response without totalClaimed,
		// which the server must reject (spec "Server state loss"; server/hooks.go AfterVerify).
		return &x402.VerifyResponse{IsValid: true, Payer: cfg.Payer, Extra: map[string]interface{}{"channelId": voucher.ChannelId}}, nil
	}
	invalid := func(reason string) (*x402.VerifyResponse, error) {
		return &x402.VerifyResponse{IsValid: false, InvalidReason: reason, Payer: cfg.Payer}, nil
	}
	maxClaimable, price := bigInt(voucher.MaxClaimableAmount), bigInt(req.Amount)
	minimum := new(big.Int).Add(state.TotalClaimed, price)
	belowClaimed := maxClaimable.Cmp(minimum) < 0 || maxClaimable.Cmp(state.TotalClaimed) <= 0
	if bs.IsDepositPayload(p.Payload) {
		// facilitator/deposit.go:339-353
		dp := must(bs.DepositPayloadFromMap(p.Payload))
		if maxClaimable.Cmp(new(big.Int).Add(state.Balance, bigInt(dp.Deposit.Amount))) > 0 {
			return invalid(facilitator.ErrMaxClaimableExceedsBal)
		}
		if belowClaimed {
			return invalid(facilitator.ErrMaxClaimableTooLow)
		}
	} else {
		// facilitator/voucher.go:149-171
		if state.Balance.Sign() == 0 {
			return invalid(facilitator.ErrChannelNotFound)
		}
		if belowClaimed {
			return invalid(facilitator.ErrMaxClaimableTooLow)
		}
		if maxClaimable.Cmp(state.Balance) > 0 {
			return invalid(facilitator.ErrMaxClaimableExceedsBal)
		}
	}
	return &x402.VerifyResponse{IsValid: true, Payer: cfg.Payer, Extra: facilitator.BuildVerifyExtra(voucher.ChannelId, &state)}, nil
}

// Settle executes a deposit onchain (vouchers never reach the facilitator in
// self-managed mode: BeforeSettle commits them locally).
func (f *stubFacilitator) Settle(_ context.Context, payloadBytes, requirementsBytes []byte) (*x402.SettleResponse, error) {
	p, req := decodeWire(payloadBytes, requirementsBytes)
	if !bs.IsDepositPayload(p.Payload) {
		panic("stub facilitator: unexpected settle of a non-deposit payload")
	}
	dp := must(bs.DepositPayloadFromMap(p.Payload))
	id := strings.ToLower(dp.Voucher.ChannelId)
	state := f.chain[id]
	if state.Balance == nil {
		state = bs.ChannelState{Balance: new(big.Int), TotalClaimed: new(big.Int), RefundNonce: new(big.Int)}
	}
	state.Balance = new(big.Int).Add(state.Balance, bigInt(dp.Deposit.Amount))
	f.chain[id] = state
	return &x402.SettleResponse{
		Success:     true,
		Payer:       dp.ChannelConfig.Payer,
		Transaction: "0x" + strings.Repeat("ab", 32),
		Network:     x402.Network(req.Network),
		Extra:       facilitator.BuildSettleExtra(dp.Voucher.ChannelId, &state),
	}, nil
}
