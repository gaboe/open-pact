-- One row per started Entra sign-in. The callback deletes it, so a state works once.
CREATE TABLE entra_logins (
    state text PRIMARY KEY,
    nonce text NOT NULL,
    verifier text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
-- The Entra account that received an invitation. NULL for an invitation that IT created.
ALTER TABLE invitations
    ADD COLUMN entra_oid text,
    ADD COLUMN entra_email text,
    ADD COLUMN entra_name text;
