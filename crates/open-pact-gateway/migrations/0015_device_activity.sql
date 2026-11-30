-- When the gateway last heard a device, and what it told the SIEM about the activity of the device.
-- The row belongs to the device (its pseudonym), not to one of its enrolments. The first claim
-- decision of a device that has an enrolment creates it, and nothing deletes it afterwards. The
-- migration writes one row for every pseudonym that has a registration, in one statement: the
-- newest of the times that its registrations hold (the later of the claim time and the enrolment
-- time of each, so the enrolment time is a lower bound), with the invitation of that registration.
-- A claim time that no registration holds any more (a manifest acceptance deletes the other
-- registrations) lives only in the sealed stored claims, which SQL
-- cannot read, and the gateway does not read them: such a device can be reported inactive earlier
-- than its last claim says, by at most the time between the time of its remaining registration and
-- that claim, until its next claim.
--
-- The row keeps no copy of the approval of the device. The sweep for silent devices reads the
-- registrations (`devices`) themselves: a device is reported only when it is approved and not
-- revoked under the manifest that the gateway enforces (the active database manifest version, else
-- the file manifest the gateway runs), so no writer of an approval, a revocation, an enrolment or a
-- manifest acceptance has to keep this table in step.
--
-- last_claim_at: the time of the newest claim decision of the device, by the clock of the database,
-- written in the claim transaction whatever the state of the enrolment was (a pending one too). The
-- sweep compares it with the same clock, so no replica clock takes part. A row that the migration
-- wrote holds a time by the clock of the old gateway.
-- first_claim_seen: the gateway has heard the device. A stored claim sets it. The migration sets it
-- false for a device none of whose registrations has a claim time or an acceptance signature (the
-- device signed the acceptance, and an acceptance is the only way that a registration with a claim
-- is deleted), so a device that never ran past its enrolment is not reported until its first claim.
-- The sweep leaves a row with it false alone.
-- threshold: the inactive threshold of the manifest that the claim was evaluated under
-- (INACTIVE_AFTER, else twice the schedule interval). Null means that no claim stored one yet (a row
-- that the migration wrote): the sweep leaves such a row alone, and the next start of a gateway sets
-- it from INACTIVE_AFTER, else from the stored manifest whose hash is threshold_manifest.
-- A manifest change of the gateway changes the threshold of a device with its next claim.
-- threshold_manifest: the manifest hash of the registration the migration built the row from. Null for
-- a row that a claim wrote. A start that fills the threshold uses this hash, never the current hash
-- of a registration, which an acceptance changes.
-- no_rule: the manifest that the claim was evaluated under has no inactivity rule, so the device is
-- never reported until a claim under a manifest with one.
-- inactive_reported_at: set when the gateway reported the device inactive, null when it is active
-- again or was never reported. state_seq counts the inactive and active transitions of the device.
-- Each one increments it in the statement that changes the mark, and the event carries it, so the
-- SIEM orders the events of one device by it. A claim of any state clears the mark.
-- invitation: the invitation of the enrolment that the claim was made under. Its note goes into the
-- events. Null when the enrolment has no invitation.
CREATE TABLE device_activity (
    pseudonym text PRIMARY KEY,
    last_claim_at timestamptz NOT NULL,
    threshold interval CHECK (threshold >= interval '0' AND threshold <= interval '3650 days'),
    no_rule boolean NOT NULL DEFAULT false,
    inactive_reported_at timestamptz,
    state_seq bigint NOT NULL DEFAULT 0,
    invitation text,
    first_claim_seen boolean NOT NULL DEFAULT true,
    threshold_manifest text
);

-- The sweep reads the devices that are not reported, the oldest claim first.
CREATE INDEX device_activity_silent ON device_activity (last_claim_at, pseudonym)
    WHERE inactive_reported_at IS NULL AND NOT no_rule AND threshold IS NOT NULL AND first_claim_seen;

INSERT INTO device_activity (pseudonym, last_claim_at, invitation, first_claim_seen, threshold_manifest)
SELECT pseudonym, heard_at, invitation, heard, manifest_hash
FROM (
    SELECT DISTINCT ON (pseudonym)
        pseudonym,
        GREATEST(last_claim_at, enrolled_at) AS heard_at,
        invitation,
        bool_or(last_claim_at IS NOT NULL OR accept_device_signature IS NOT NULL)
            OVER (PARTITION BY pseudonym) AS heard,
        manifest_hash
    FROM devices
    ORDER BY pseudonym, GREATEST(last_claim_at, enrolled_at) DESC, enrolled_at DESC, manifest_hash
) newest;
