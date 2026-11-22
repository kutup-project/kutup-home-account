-- Gate: a one-time code belongs to the browser that started the flow. `state_hash` is the SHA-256
-- of that browser's state cookie on the gated host; codes without one are never accepted.
ALTER TABLE gate_codes ADD COLUMN state_hash TEXT;

-- OIDC: a used authorization code is kept (marked) for as long as its tokens can live, so that a
-- second use is recognised and the tokens issued from it are revoked.
ALTER TABLE oidc_codes ADD COLUMN used_at INTEGER;
ALTER TABLE access_tokens ADD COLUMN code_hash TEXT;
CREATE INDEX access_tokens_code ON access_tokens (code_hash);
