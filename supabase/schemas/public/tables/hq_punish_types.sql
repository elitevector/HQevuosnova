CREATE TABLE "public"."hq_punish_types" (
  "id"          uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "name"        text                     NOT NULL,
  "description" text                     NOT NULL DEFAULT ''::text,
  "severity"    integer                  NOT NULL DEFAULT 1,
  "days"        integer,
  "color"       text                     NOT NULL DEFAULT '#ff8a8a'::text,
  "sort"        integer                  NOT NULL DEFAULT 0,
  "created_at"  timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "hq_punish_types_days_check" CHECK (((days IS NULL) OR ((days >= 1) AND (days <= 3650)))),
  CONSTRAINT "hq_punish_types_pkey" PRIMARY KEY (id),
  CONSTRAINT "hq_punish_types_severity_check" CHECK (((severity >= 1) AND (severity <= 5)))
);

ALTER TABLE "public"."hq_punish_types"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_punish_types" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_punish_types" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_punish_types" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_punish_types" FROM "anon", "authenticated";
