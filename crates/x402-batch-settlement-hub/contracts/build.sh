#!/usr/bin/env bash
# Recompiles the batch-settlement contracts from the self-contained solc input and
# rewrites the committed artifacts in this directory. `make contracts` runs it;
# `make contracts-check` runs it and fails on a git diff. The CREATE2 address
# check is the Rust test `contracts::tests::canonical_create2_addresses`.
#
# Needs docker and jq. Output is deterministic (no metadata hash, no CBOR).
set -euo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
SOLC_IMAGE=${SOLC_IMAGE:-ethereum/solc:0.8.28@sha256:b3b83d65e1eae916b58e0c19b9051afa7ffc93e00f8210196639dee794a2a98a}
EXPECTED_INPUT_SHA=530558b600f934777c2fdd83e4f590b9cade2f298489b4a32931e852b0e8e1a1

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

actual=$(sha256 "$DIR/solc-input.json")
if [ "$actual" != "$EXPECTED_INPUT_SHA" ]; then
  echo "solc-input.json sha256 $actual, expected $EXPECTED_INPUT_SHA" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

docker run --rm -i --platform linux/amd64 "$SOLC_IMAGE" --standard-json <"$DIR/solc-input.json" >"$tmp/out.json"
if ! jq -e '[.errors[]? | select(.severity == "error")] | length == 0' "$tmp/out.json" >/dev/null; then
  jq -r '.errors[] | select(.severity == "error") | .formattedMessage' "$tmp/out.json" >&2
  exit 1
fi

extract() {
  local file=$1 name=$2
  jq --arg f "$file" --arg n "$name" '.contracts[$f][$n] | {
      abi: .abi,
      bytecode: ("0x" + .evm.bytecode.object),
      deployedBytecode: ("0x" + .evm.deployedBytecode.object),
      immutableReferences: (.evm.deployedBytecode.immutableReferences // {})
    }' "$tmp/out.json" >"$DIR/$name.json"
  jq -r '.bytecode' "$DIR/$name.json" >"$DIR/$name.initcode.hex"
}

extract src/x402BatchSettlement.sol x402BatchSettlement
extract src/periphery/ERC3009DepositCollector.sol ERC3009DepositCollector
jq '.abi' "$DIR/x402BatchSettlement.json" >"$DIR/x402BatchSettlement.abi.json"

echo "wrote artifacts to $DIR"
