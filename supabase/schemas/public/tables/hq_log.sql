CREATE TABLE "public"."hq_log" (
  "id"      bigint                   NOT NULL DEFAULT nextval('public.hq_log_id_seq'::regclass),
  "at"      timestamp with time zone NOT NULL DEFAULT now(),
  "actor"   text                     NOT NULL DEFAULT ''::text,
  "action"  text                     NOT NULL,
  "target"  text                     NOT NULL DEFAULT ''::text,
  "details" jsonb                    NOT NULL DEFAULT '{}'::jsonb,
  CONSTRAINT "hq_log_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."hq_log"
  ENABLE ROW LEVEL SECURITY;

ALTER SEQUENCE "public"."hq_log_id_seq" OWNED BY "public"."hq_log"."id";

CREATE INDEX hq_log_at_idx ON public.hq_log USING btree (at DESC);

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_log" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_log" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_log" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_log" FROM "anon", "authenticated";
