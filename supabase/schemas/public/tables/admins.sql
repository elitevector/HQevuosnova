CREATE TABLE "public"."admins" (
  "discord_id" text                     NOT NULL,
  "name"       text,
  "role"       text                     NOT NULL,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "admins_pkey" PRIMARY KEY (discord_id),
  CONSTRAINT "admins_role_check" CHECK ((role = ANY (ARRAY['viewer'::text, 'reviewer'::text, 'owner'::text])))
);

ALTER TABLE "public"."admins"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."admins" TO "service_role";

REVOKE ALL ON TABLE "public"."admins" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."admins" TO "postgres";

REVOKE ALL ON TABLE "public"."admins" FROM "anon", "authenticated";
