CREATE TABLE "public"."hq_ranks" (
  "id"         uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "unit"       text                     NOT NULL DEFAULT ''::text,
  "name"       text                     NOT NULL,
  "short"      text                     NOT NULL DEFAULT ''::text,
  "sort"       integer                  NOT NULL DEFAULT 0,
  "color"      text                     NOT NULL DEFAULT '#ffffff'::text,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "hq_ranks_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."hq_ranks"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_ranks" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_ranks" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_ranks" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_ranks" FROM "anon", "authenticated";
