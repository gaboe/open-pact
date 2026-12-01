-- Why a control fails: 'value' when its result failed or was unknown, 'not_collected' when the signed
-- manifest does not collect it and the owner has not accepted the manifest that requires it. A start
-- counts only for the cause that began it: a claim that finds the control failing for the other
-- cause restarts first_failed_at at its decision time and stores the new grace end, as a new failure
-- would. The gateway writes a cause on every row it stores. A row written before this migration, or
-- by a gateway pod without this column during a rolling update, has no cause (null) and counts as
-- 'value': it never counts as a wait for acceptance, so a claim that finds the control waiting for
-- acceptance restarts it once.
-- This is the only statement of the migration.
ALTER TABLE control_failures ADD COLUMN cause text;
