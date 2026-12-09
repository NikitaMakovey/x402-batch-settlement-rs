# Developer entry points. CI runs the same commands (.github/workflows/ci.yml).
CARGO ?= cargo
GO ?= go

.PHONY: all ci fmt fmt-check lint test proptest-full vectors vectors-check vet toolchain-check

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
	PROPTEST_CASES=10000 $(CARGO) test --release --locked --test proptest_state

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
