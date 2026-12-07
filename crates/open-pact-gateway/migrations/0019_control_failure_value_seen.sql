-- Whether the gateway has seen a known failing value (not 'unknown') for this failure since its start.
-- An 'unknown' of such a control keeps the control's own grace, counted from first_failed_at, so a
-- measurement error after a real failure cannot lengthen the wait to unknown_grace or reopen access
-- that the grace of the known failure ended. A passing value deletes the row, and the mark with it.
-- Null counts as false: a row written before this column, or by an older pod during a rolling update,
-- keeps today's behaviour, so the migration denies no device by itself.
ALTER TABLE control_failures ADD COLUMN value_seen boolean;
