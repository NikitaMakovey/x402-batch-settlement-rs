#!/bin/sh
# Deploys the local batch-settlement stack on anvil at the canonical addresses.
#
#   1. MockUSDC3009 ("USDC", "2") as the first CREATE of anvil account #0
#      -> 0x5FbDB2315678afecb367f032d93F642f64180aa3
#   2. the Arachnid CREATE2 deployer, only if anvil did not preinstall it
#   3. x402BatchSettlement through CREATE2 -> 0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003
#   4. ERC3009DepositCollector(settlement) through CREATE2
#      -> 0x4020806089470a89826cB9fB1f4059150b550004
#   5. asserts code at all of them and writes $OUT_DIR/addresses.json
#
# Idempotent: every step is skipped when the code is already there. Runs in the
# foundry image (it needs `cast`), with the artifacts directory mounted read-only.
# Environment: RPC_URL, ARTIFACTS_DIR (*.initcode.hex, create2-deployer.runtime.hex),
# TOKEN_BIN (default $ARTIFACTS_DIR/MockUSDC3009.bin), OUT_DIR.
# The main repo keeps the same script at deploy/e2e-batch/deploy.sh.
set -eu

RPC_URL=${RPC_URL:-http://anvil:8545}
ARTIFACTS_DIR=${ARTIFACTS_DIR:-/artifacts}
OUT_DIR=${OUT_DIR:-/out}
# The main repo keeps the token next to its other test contracts.
TOKEN_BIN=${TOKEN_BIN:-$ARTIFACTS_DIR/MockUSDC3009.bin}

DEPLOYER_EOA=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil account #0 (unlocked)
TOKEN=0x5FbDB2315678afecb367f032d93F642f64180aa3
CREATE2_DEPLOYER=0x4e59b44847b379578588920cA78FbF26c0B4956C
BATCH=0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003
COLLECTOR=0x4020806089470a89826cB9fB1f4059150b550004
BATCH_SALT=000000000000000000000000000000000000000000000000e000000005be885c
COLLECTOR_SALT=0000000000000000000000000000000000000000000000001800000007a95284

has_code() {
  [ "$(cast code --rpc-url "$RPC_URL" "$1")" != "0x" ]
}

# send_tx <to|null> <0x-data>: eth_sendTransaction from the unlocked account #0,
# then wait for a successful receipt.
send_tx() {
  to=$1
  data=$2
  if [ "$to" = null ]; then to_field=''; else to_field="\"to\":\"$to\","; fi
  hash=$(cast rpc --rpc-url "$RPC_URL" eth_sendTransaction \
    "{\"from\":\"$DEPLOYER_EOA\",${to_field}\"data\":\"$data\",\"gas\":\"0x1000000\"}" | tr -d '"')
  status=$(cast receipt --rpc-url "$RPC_URL" "$hash" status)
  case "$status" in
    1* | true | *success*) ;;
    *) echo "transaction $hash failed: status $status" >&2; exit 1 ;;
  esac
}

strip0x() { sed 's/^0x//' | tr -d '\n\r '; }

chain_id=$(cast chain-id --rpc-url "$RPC_URL")

# 1. Test token.
if ! has_code "$TOKEN"; then
  nonce=$(cast nonce --rpc-url "$RPC_URL" "$DEPLOYER_EOA")
  if [ "$nonce" != 0 ]; then
    echo "account #0 nonce is $nonce: MockUSDC3009 would not land at $TOKEN" >&2
    exit 1
  fi
  args=$(cast abi-encode "constructor(string,string)" USDC 2 | strip0x)
  send_tx null "0x$(strip0x <"$TOKEN_BIN")$args"
fi

# 2. Deterministic deployer.
if ! has_code "$CREATE2_DEPLOYER"; then
  cast rpc --rpc-url "$RPC_URL" anvil_setCode "$CREATE2_DEPLOYER" \
    "0x$(strip0x <"$ARTIFACTS_DIR/create2-deployer.runtime.hex")" >/dev/null
fi

# 3. Settlement contract.
if ! has_code "$BATCH"; then
  send_tx "$CREATE2_DEPLOYER" "0x$BATCH_SALT$(strip0x <"$ARTIFACTS_DIR/x402BatchSettlement.initcode.hex")"
fi

# 4. ERC-3009 deposit collector, constructor argument = settlement address.
if ! has_code "$COLLECTOR"; then
  arg=$(cast abi-encode "constructor(address)" "$BATCH" | strip0x)
  send_tx "$CREATE2_DEPLOYER" "0x$COLLECTOR_SALT$(strip0x <"$ARTIFACTS_DIR/ERC3009DepositCollector.initcode.hex")$arg"
fi

# 5. Everything is where the SDKs expect it.
for addr in "$TOKEN" "$BATCH" "$COLLECTOR"; do
  if ! has_code "$addr"; then
    echo "no code at $addr after deployment (CREATE2 address mismatch?)" >&2
    exit 1
  fi
done

mkdir -p "$OUT_DIR"
printf '{"chainId":%s,"token":"%s","batchSettlement":"%s","erc3009Collector":"%s"}\n' \
  "$chain_id" "$TOKEN" "$BATCH" "$COLLECTOR" >"$OUT_DIR/addresses.json"
cat "$OUT_DIR/addresses.json"
