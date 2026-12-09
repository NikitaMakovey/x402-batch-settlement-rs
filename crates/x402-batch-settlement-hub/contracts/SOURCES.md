# Contract artifacts

These files are the batch-settlement contracts the hub talks to, plus the local test
token. The main repo (`x402-spend-gateway`, `test/contracts/`) holds the same files.

## Batch settlement

`solc-input.json` is a self-contained solc standard-JSON input: all 36 sources are
inlined, so compiling it needs no network. Its sha256 is
`530558b600f934777c2fdd83e4f590b9cade2f298489b4a32931e852b0e8e1a1`.

| Source | Commit | License |
|---|---|---|
| x402 `contracts/evm/src` (`x402BatchSettlement.sol`, `periphery/*`, `interfaces/*`) | x402-foundation/x402 `0e6e8c55d86b4f14234fb6e49a4052074fb93e57` | Apache-2.0 |
| OpenZeppelin Contracts (`lib/openzeppelin-contracts`, the x402 submodule pin) | `fcbae5394ae8ad52d8e580a3477db99814b9d565` | MIT |

Compiler: `ethereum/solc:0.8.28@sha256:b3b83d65e1eae916b58e0c19b9051afa7ffc93e00f8210196639dee794a2a98a`,
optimizer on (200 runs), `evmVersion` cancun, `viaIR` false, metadata
`bytecodeHash: none`, `appendCBOR: false` (the upstream `foundry.toml`).

`make contracts` (`build.sh`) compiles the input and writes:

- `x402BatchSettlement.json`, `ERC3009DepositCollector.json`: abi, bytecode,
  deployedBytecode, immutableReferences (the hub's startup code check fills the
  immutable ranges with the values expected on its chain and compares every byte);
- `x402BatchSettlement.initcode.hex`, `ERC3009DepositCollector.initcode.hex`: creation
  code (`deploy/deploy.sh` sends `salt ‖ initcode[‖ args]` to the CREATE2 deployer);
- `x402BatchSettlement.abi.json`.

`make contracts-check` re-runs it and fails on a diff. The test
`contracts::tests::canonical_create2_addresses` fails unless the CREATE2 addresses
through the deterministic deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C` with the
upstream salts are the canonical ones:

| Contract | Salt | keccak(initcode[‖ args]) | Address |
|---|---|---|---|
| x402BatchSettlement | `0x…e000000005be885c` | `0xed07c0a1…8135850f6` | `0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003` |
| ERC3009DepositCollector (arg: settlement) | `0x…1800000007a95284` | `0x14c37565…4621a8022` | `0x4020806089470a89826cB9fB1f4059150b550004` |

`create2-deployer.runtime.hex` is the runtime code of the Arachnid deterministic
deployment proxy (MIT). anvil preinstalls it; `deploy.sh` sets it only if missing.

## MockUSDC3009 (test token)

Copied from the main repo (`test/contracts/MockUSDC3009.{sol,abi,bin}`), which owns it.
It has the `receiveWithAuthorization(…, bytes signature)` overload that
`ERC3009DepositCollector.collect` calls. Compiled there with
`ethereum/solc:0.8.28` (same digest), `--optimize`. License Apache-2.0.

| File | sha256 |
|---|---|
| `MockUSDC3009.sol` | `cdd3ac6069cf0efd2af16768ea5013552acb35a92a1fcf48e2e66a9a1023afc6` |
| `MockUSDC3009.abi.json` | `7a6f5a396178379bd170c1a4d29ca9e0d8cae17f5ddca1adf5dcec281e183696` |
| `MockUSDC3009.bin` | `8ca522fc396c02f5cd330f5f38b0002ba10a067c516e66aeac1d7511fef468ae` |

On anvil it is the first CREATE of account #0, so it lands at
`0x5FbDB2315678afecb367f032d93F642f64180aa3`, with constructor arguments
`("USDC", "2")`.
