CREATE TABLE "public"."evu_admin" (
  "id"        integer NOT NULL DEFAULT 1,
  "pass_hash" text    NOT NULL,
  CONSTRAINT "evu_admin_id_check" CHECK ((id = 1)),
  CONSTRAINT "evu_admin_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."evu_admin"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_admin" TO "service_role";

REVOKE ALL ON TABLE "public"."evu_admin" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_admin" TO "postgres";

REVOKE ALL ON TABLE "public"."evu_admin" FROM "anon", "authenticated";
