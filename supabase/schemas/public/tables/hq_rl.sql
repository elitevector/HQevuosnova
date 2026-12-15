CREATE TABLE "public"."hq_rl" (
  "user_id" uuid NOT NULL,
  "bucket" text NOT NULL,
  "win" timestamp with time zone NOT NULL,
  "n" integer NOT NULL DEFAULT 0,
  CONSTRAINT "hq_rl_pkey" PRIMARY KEY (user_id, bucket, win)
);

ALTER TABLE "public"."hq_rl" ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE
  ON TABLE "public"."hq_rl" TO "service_role";
REVOKE ALL ON TABLE "public"."hq_rl" FROM "postgres";
GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE
  ON TABLE "public"."hq_rl" TO "postgres";
REVOKE ALL ON TABLE "public"."hq_rl" FROM "anon", "authenticated";
