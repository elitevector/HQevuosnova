CREATE TABLE "public"."hq_attempts" (
  "id"      bigint                   NOT NULL DEFAULT nextval('public.hq_attempts_id_seq'::regclass),
  "at"      timestamp with time zone NOT NULL DEFAULT now(),
  "user_id" uuid,
  "ok"      boolean                  NOT NULL,
  CONSTRAINT "hq_attempts_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."hq_attempts"
  ENABLE ROW LEVEL SECURITY;

ALTER SEQUENCE "public"."hq_attempts_id_seq" OWNED BY "public"."hq_attempts"."id";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_attempts" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_attempts" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_attempts" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_attempts" FROM "anon", "authenticated";

CREATE INDEX "hq_attempts_failed_user_at_idx"
  ON "public"."hq_attempts" USING btree ("user_id", "at" DESC)
  WHERE (NOT "ok");

CREATE INDEX "hq_attempts_cleanup_at_idx"
  ON "public"."hq_attempts" USING btree ("at");
