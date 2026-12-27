-- 0011_pending_totp_secret.sql: holds the secret of a new authenticator until a code from it is
-- confirmed, so the current authenticator keeps working while somebody sets up another one.

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_secret_enc BYTEA;
