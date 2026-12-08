-- What the newest claim evaluation said about the owner's consent to the enforced manifest: its hash,
-- the earliest end of the grace of a control the signed manifest does not collect, and the id of the
-- stored claim that said it. Purge clears the pair when that claim leaves the store. All stay null
-- until a claim that needs the consent writes them; a claim without one clears them.
ALTER TABLE devices ADD COLUMN consent_manifest text, ADD COLUMN consent_until timestamptz,
    ADD COLUMN consent_claim bigint;
