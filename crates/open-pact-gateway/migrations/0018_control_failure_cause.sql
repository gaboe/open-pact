-- Why a control fails: 'value' when its result failed or was unknown, 'not_collected' when the signed
-- manifest does not collect it and the owner has not accepted the manifest that requires it. A start
-- counts only for the cause that began it: a claim that finds the control failing for the other
-- cause restarts first_failed_at at its decision time and stores the new grace end, as a new failure
-- would. The gateway writes a cause on every row it stores. A row written by a gateway pod without
-- this column during a rolling update has no cause (null) and counts as 'value': it never counts as a
-- wait for acceptance, so a claim that finds the control waiting for acceptance restarts it once.
-- The delete drops every start stored before this migration. Such a row does not say whether it waits
-- for an acceptance, so every grace that runs at the upgrade starts again once, at the next claim that
-- needs the acceptance.
ALTER TABLE control_failures ADD COLUMN cause text;
DELETE FROM control_failures;
