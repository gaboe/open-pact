-- A required control that a claim did not report, and when the first such claim saw it. Kept apart
-- from control_failures: a missing result denies at once and has no grace, so its start must not
-- start one. The table starts empty. The gateway writes each miss at the next claim that makes it,
-- with the decision time of that claim, as it writes first_failed_at in control_failures.
-- seen_at is the decision time of the last claim a gateway that knows this table stored the row for.
-- A claim that a pod without this table handled in between leaves last_claim_at ahead of seen_at: the
-- list then shows no such miss, and the next miss starts again instead of keeping a start that spans
-- a claim nobody recorded.
CREATE TABLE control_omissions (
    pseudonym text NOT NULL,
    manifest_hash text NOT NULL,
    control text NOT NULL,
    missing_since timestamptz NOT NULL,
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (pseudonym, manifest_hash, control),
    FOREIGN KEY (pseudonym, manifest_hash) REFERENCES devices ON DELETE CASCADE ON UPDATE CASCADE
);
