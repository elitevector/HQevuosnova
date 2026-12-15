CREATE TABLE "public"."evu_sessions" (
  "token"      text                     NOT NULL,
  "expires_at" timestamp with time zone NOT NULL,
  CONSTRAINT "evu_sessions_pkey" PRIMARY KEY (token)
);

ALTER TABLE "public"."evu_sessions"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_sessions" TO "service_role";

REVOKE ALL ON TABLE "public"."evu_sessions" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_sessions" TO "postgres";

REVOKE ALL ON TABLE "public"."evu_sessions" FROM "anon", "authenticated";
