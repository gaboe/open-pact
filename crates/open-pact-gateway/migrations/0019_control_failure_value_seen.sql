-- A known failing value (not 'unknown') of a control, once seen for a device and kept until a passing
-- value arrives. An 'unknown' of such a control keeps the control's own grace, counted from
-- first_failed_at, so a measurement error after a real failure cannot lengthen the wait to
-- unknown_grace or reopen access that the grace of the known failure ended.
-- The fact belongs to the device and the control, not to a registration: no foreign key to devices,
-- so accepting a manifest or deleting a registration neither moves nor drops it. Only a passing
-- value of the control, judged under the registration in use, deletes the row. Whether the control
-- still counts as failing is judged against the active manifest when a claim is evaluated.
CREATE TABLE known_failures (
    pseudonym text NOT NULL,
    control text NOT NULL,
    first_failed_at timestamptz NOT NULL,
    PRIMARY KEY (pseudonym, control)
);
