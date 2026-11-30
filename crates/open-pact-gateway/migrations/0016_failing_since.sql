-- When the grace of a failing control ends, as the claim that wrote it decided: null when the grace
-- never ends, when that claim denied access, and when a gateway pod that does not know this column
-- wrote the row during a rolling update. The next claim of the device stores the end.
-- This is the only statement of the migration, and 0017 holds the next one: each commits and releases
-- its locks before the next starts, so a gateway pod of an earlier version that still accepts a
-- manifest (a lock on devices, then a cascade into control_failures) cannot deadlock with this one.
ALTER TABLE control_failures ADD COLUMN grace_ends_at timestamptz;
