# Developer entry points. CI runs the same commands (.github/workflows/ci.yml).
CARGO ?= cargo
GO ?= go

.PHONY: all ci fmt fmt-check lint test proptest-full vectors vectors-check vet toolchain-check \
	contracts contracts-check it-up it-down it-pg it-anvil it docker-build

all: ci

ci: toolchain-check fmt-check lint test vet vectors-check

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

test:
	$(CARGO) test --workspace --locked

# Full property run: 10 000 cases per property, optimised build (under a minute).
proptest-full:
	PROPTEST_CASES=10000 $(CARGO) test --release --locked -p x402-batch-settlement --test proptest_state

# --- R2 hub -------------------------------------------------------------------

HUB_DIR := crates/x402-batch-settlement-hub
COMPOSE := docker compose -p x402hub-it -f deploy/compose.yaml
# Host ports of the integration stack (override if taken).
IT_ANVIL_PORT ?= 18545
IT_PG_PORT ?= 15432
IT_ENV := ANVIL_PORT=$(IT_ANVIL_PORT) POSTGRES_PORT=$(IT_PG_PORT)
IT_DB := postgres://hub:hub@127.0.0.1:$(IT_PG_PORT)/hub

# Recompile the contracts (docker solc 0.8.28 by digest) into $(HUB_DIR)/contracts.
contracts:
	$(HUB_DIR)/contracts/build.sh

# Fails when a fresh compilation differs from the committed artifacts.
contracts-check: contracts
	git diff --exit-code -- $(HUB_DIR)/contracts
	test -z "$$(git status --porcelain -- $(HUB_DIR)/contracts)"

# anvil + canonical contracts (deploy/deploy.sh) + Postgres. FOUNDRY_IMAGE overrides
# the digest-pinned foundry image (deploy/compose.yaml).
it-up:
	$(IT_ENV) $(COMPOSE) up -d --wait anvil postgres
	$(IT_ENV) $(COMPOSE) run --rm deployer

it-down:
	$(IT_ENV) $(COMPOSE) --profile hub down -v

# Postgres tests: row locking, SKIP LOCKED claims, schema guards, and the restart
# proptest on PgStore.
it-pg:
	HUB_TEST_DATABASE_URL=$(IT_DB) PROPTEST_CASES=$${PROPTEST_CASES:-32} \
	  $(CARGO) test --locked -p x402-batch-settlement-hub --test pg_store --test proptest_restart

# Real contracts on anvil: deposit -> 100 vouchers -> restart -> 1 claim.
it-anvil:
	HUB_IT_RPC_URL=http://127.0.0.1:$(IT_ANVIL_PORT) HUB_IT_DATABASE_URL=$(IT_DB) \
	  $(CARGO) test --locked -p x402-batch-settlement-hub --test anvil -- --nocapture

it: it-up it-pg it-anvil

docker-build:
	docker build -f $(HUB_DIR)/Dockerfile -t x402-batch-settlement-hub:local .

# Regenerate testdata/vectors.json from the official Go SDK. Deterministic.
vectors:
	cd tools/vectorgen && $(GO) run . -out ../../testdata/vectors.json

# Fails when the committed vectors differ from a fresh generation.
vectors-check: vectors
	git diff --exit-code -- testdata/vectors.json
	test -z "$$(git status --porcelain -- testdata/vectors.json)"

vet:
	test -z "$(shell cd tools/vectorgen && gofmt -l .)"
	cd tools/vectorgen && $(GO) vet ./...

# rust-toolchain.toml and mise.toml must pin the same Rust release.
RUST_TOOLCHAIN_PIN := $(shell sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
RUST_MISE_PIN := $(shell sed -n 's/^rust = "\(.*\)"/\1/p' mise.toml)

toolchain-check:
	test "$(RUST_TOOLCHAIN_PIN)" = "$(RUST_MISE_PIN)"
