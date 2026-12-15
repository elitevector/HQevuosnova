CREATE TABLE "public"."hq_settings" (
  "id"                 integer NOT NULL DEFAULT 1,
  "allow_upload"       boolean NOT NULL DEFAULT true,
  "allow_url"          boolean NOT NULL DEFAULT true,
  "roster_for_members" boolean NOT NULL DEFAULT true,
  CONSTRAINT "hq_settings_id_check" CHECK ((id = 1)),
  CONSTRAINT "hq_settings_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."hq_settings"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_settings" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_settings" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_settings" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_settings" FROM "anon", "authenticated";
