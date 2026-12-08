-- What the newest claim evaluation said about the owner's consent to the enforced manifest: its hash
-- and the earliest end of the grace of a control the signed manifest does not collect. Both stay null
-- until a claim that needs the consent writes them; a claim without one clears them. A hash and a
-- timestamp per pseudonym, like control_failures.
ALTER TABLE devices ADD COLUMN consent_manifest text, ADD COLUMN consent_until timestamptz;
