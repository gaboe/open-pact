-- Why a control fails: 'value' when its result failed or was unknown, 'not_collected' when the signed
-- manifest does not collect it and the owner has not accepted the manifest that requires it. A start
-- counts only for the cause that began it: a claim that finds the control failing for the other
-- cause restarts first_failed_at at its decision time and stores the new grace end, as a new failure
-- would. A row that a gateway pod without this column wrote during a rolling update keeps the
-- default 'value'; the next claim that a new pod stores corrects it.
-- This is the only statement of the migration.
ALTER TABLE control_failures ADD COLUMN cause text NOT NULL DEFAULT 'value';
