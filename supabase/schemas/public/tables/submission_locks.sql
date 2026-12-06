CREATE TABLE "public"."submission_locks" (
  "discord_id"       text                     NOT NULL,
  "locked_until"     timestamp with time zone NOT NULL,
  "last_application" uuid,
  CONSTRAINT "submission_locks_pkey" PRIMARY KEY (discord_id)
);

ALTER TABLE "public"."submission_locks"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."submission_locks" TO "service_role";

REVOKE ALL ON TABLE "public"."submission_locks" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."submission_locks" TO "postgres";

REVOKE ALL ON TABLE "public"."submission_locks" FROM "anon", "authenticated";
