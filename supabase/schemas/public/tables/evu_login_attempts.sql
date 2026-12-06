CREATE TABLE "public"."evu_login_attempts" (
  "id" bigint                   NOT NULL DEFAULT nextval('public.evu_login_attempts_id_seq'::regclass),
  "at" timestamp with time zone NOT NULL DEFAULT now(),
  "ok" boolean                  NOT NULL,
  CONSTRAINT "evu_login_attempts_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."evu_login_attempts"
  ENABLE ROW LEVEL SECURITY;

ALTER SEQUENCE "public"."evu_login_attempts_id_seq" OWNED BY "public"."evu_login_attempts"."id";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_login_attempts" TO "service_role";

REVOKE ALL ON TABLE "public"."evu_login_attempts" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_login_attempts" TO "postgres";

REVOKE ALL ON TABLE "public"."evu_login_attempts" FROM "anon", "authenticated";
