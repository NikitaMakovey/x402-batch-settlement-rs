-- x402 batch-settlement hub schema (R2 contract §4.6).
-- u128 amounts are numeric(39,0), uint256 numeric(78,0); the hub reads them as text.

CREATE TABLE hub_channels (
  channel_id            bytea PRIMARY KEY CHECK (octet_length(channel_id) = 32),
  network               text   NOT NULL,
  payer                 bytea  NOT NULL CHECK (octet_length(payer) = 20),
  payer_authorizer      bytea  NOT NULL CHECK (octet_length(payer_authorizer) = 20),
  receiver              bytea  NOT NULL CHECK (octet_length(receiver) = 20),
  receiver_authorizer   bytea  NOT NULL CHECK (octet_length(receiver_authorizer) = 20),
  token                 bytea  NOT NULL CHECK (octet_length(token) = 20),
  withdraw_delay        integer NOT NULL,
  salt                  bytea  NOT NULL CHECK (octet_length(salt) = 32),
  ceiling               numeric(39,0) NOT NULL DEFAULT 0,      -- R1 ChannelRecord.ceiling (high-water mark)
  voucher_max_claimable numeric(39,0) NULL,                    -- R1 voucher.max_claimable (= ceiling when set)
  voucher_signature     bytea  NULL CHECK (octet_length(voucher_signature) = 65),
  voucher_signer        bytea  NULL CHECK (octet_length(voucher_signer) = 20),
  charged               numeric(39,0) NOT NULL DEFAULT 0,      -- chargedCumulativeAmount
  sequence              bigint NOT NULL DEFAULT 0,
  pending_sequence      bigint NULL,
  pending_max_charge    numeric(39,0) NULL,
  pending_expires_at_ms bigint NULL,
  onchain_balance       numeric(39,0) NULL,                    -- NULL = never observed (R1 fails closed)
  onchain_total_claimed numeric(39,0) NOT NULL DEFAULT 0,
  withdraw_requested_at bigint NOT NULL DEFAULT 0,
  withdraw_amount       numeric(39,0) NOT NULL DEFAULT 0 CHECK (withdraw_amount >= 0), -- pendingWithdrawals(id).amount
  refund_nonce          numeric(78,0) NOT NULL DEFAULT 0,
  onchain_synced_at     timestamptz NULL,
  claim_target          numeric(39,0) NOT NULL DEFAULT 0,      -- totalClaimed of the latest signed claim tx
  claim_tx_id           bigint NULL,                            -- in-flight claim (FK below)
  last_request_at       timestamptz NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  CHECK (ceiling >= 0 AND charged >= 0 AND claim_target >= 0 AND onchain_total_claimed >= 0),
  CHECK (charged <= ceiling),
  CHECK (claim_target <= charged),                              -- never claim more than charged
  CHECK (onchain_total_claimed <= ceiling),                     -- R1 observe_onchain raises ceiling first
  CHECK ((voucher_max_claimable IS NULL) = (voucher_signature IS NULL)
     AND (voucher_signature IS NULL) = (voucher_signer IS NULL)),
  CHECK (voucher_max_claimable IS NULL OR voucher_max_claimable = ceiling),
  CHECK ((pending_sequence IS NULL) = (pending_max_charge IS NULL)
     AND (pending_sequence IS NULL) = (pending_expires_at_ms IS NULL))
);

-- Append-only audit of acceptances (restart and property-test oracle).
CREATE TABLE hub_vouchers (
  channel_id    bytea  NOT NULL REFERENCES hub_channels (channel_id),
  sequence      bigint NOT NULL,
  kind          text   NOT NULL CHECK (kind IN ('deposit', 'voucher')),
  max_claimable numeric(39,0) NOT NULL,
  signature     bytea  NOT NULL,
  price         numeric(39,0) NOT NULL,
  charge        numeric(39,0) NULL,
  accepted_at   timestamptz NOT NULL,
  committed_at  timestamptz NULL,
  released_at   timestamptz NULL,
  PRIMARY KEY (channel_id, sequence),
  CHECK ((charge IS NULL) = (committed_at IS NULL)),
  CHECK (charge IS NULL OR charge <= price)
);

-- charge/committed_at/released_at are set once; nothing else changes; no deletes.
CREATE FUNCTION hub_vouchers_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'hub_vouchers is append-only';
  END IF;
  IF NEW.channel_id IS DISTINCT FROM OLD.channel_id OR NEW.sequence IS DISTINCT FROM OLD.sequence
     OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.max_claimable IS DISTINCT FROM OLD.max_claimable
     OR NEW.signature IS DISTINCT FROM OLD.signature OR NEW.price IS DISTINCT FROM OLD.price
     OR NEW.accepted_at IS DISTINCT FROM OLD.accepted_at THEN
    RAISE EXCEPTION 'hub_vouchers: immutable column changed';
  END IF;
  IF (OLD.charge IS NOT NULL AND NEW.charge IS DISTINCT FROM OLD.charge)
     OR (OLD.committed_at IS NOT NULL AND NEW.committed_at IS DISTINCT FROM OLD.committed_at)
     OR (OLD.released_at IS NOT NULL AND NEW.released_at IS DISTINCT FROM OLD.released_at) THEN
    RAISE EXCEPTION 'hub_vouchers: charge, committed_at and released_at are set once';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER hub_vouchers_guard BEFORE UPDATE OR DELETE ON hub_vouchers
  FOR EACH ROW EXECUTE FUNCTION hub_vouchers_guard();

CREATE TABLE hub_txs (
  id           bigserial PRIMARY KEY,
  kind         text   NOT NULL CHECK (kind IN ('deposit', 'claim', 'settle', 'refund')),
  status       text   NOT NULL CHECK (status IN ('signed', 'broadcast', 'mined', 'reverted', 'failed', 'finalized')),
  sender       bytea  NOT NULL CHECK (octet_length(sender) = 20),
  nonce        bigint NOT NULL CHECK (nonce >= 0),
  raw_tx       bytea  NOT NULL,
  tx_hash      bytea  NOT NULL UNIQUE CHECK (octet_length(tx_hash) = 32),
  dedupe_key   text   NULL UNIQUE,                               -- deposit: 'deposit:{payer}:{erc3009 nonce}'
  payload      jsonb  NOT NULL,
  block_number bigint NULL,
  error        text   NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (sender, nonce)
);

CREATE INDEX hub_txs_open_idx ON hub_txs (id) WHERE status IN ('signed', 'broadcast', 'mined');

ALTER TABLE hub_channels
  ADD CONSTRAINT hub_channels_claim_tx_fk FOREIGN KEY (claim_tx_id) REFERENCES hub_txs (id);

CREATE INDEX hub_channels_claimable_idx ON hub_channels (channel_id)
  WHERE claim_tx_id IS NULL AND voucher_signature IS NOT NULL;

CREATE TABLE hub_claim_rows (
  tx_id         bigint NOT NULL REFERENCES hub_txs (id),
  channel_id    bytea  NOT NULL REFERENCES hub_channels (channel_id),
  max_claimable numeric(39,0) NOT NULL,
  total_claimed numeric(39,0) NOT NULL,
  signature     bytea  NOT NULL,
  PRIMARY KEY (tx_id, channel_id),
  CHECK (total_claimed <= max_claimable)
);

CREATE TABLE hub_nonces (
  sender     bytea  PRIMARY KEY CHECK (octet_length(sender) = 20),
  next_nonce bigint NOT NULL CHECK (next_nonce >= 0)
);
