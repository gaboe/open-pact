-- The system the newest claim under this enrolment came from. The consent deadline counts only the
-- controls the manifest requires on that system. Null until a claim under the enrolment writes it.
ALTER TABLE devices ADD COLUMN os text;
