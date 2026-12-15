CREATE TABLE "public"."admin_log" (
  "id"               uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "created_at"       timestamp with time zone NOT NULL DEFAULT now(),
  "admin_discord_id" text,
  "admin_name"       text,
  "application_id"   uuid,
  "action"           text                     NOT NULL,
  "details"          jsonb                    NOT NULL DEFAULT '{}'::jsonb,
  CONSTRAINT "admin_log_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."admin_log"
  ENABLE ROW LEVEL SECURITY;

CREATE INDEX admin_log_app_idx ON public.admin_log USING btree (application_id);

CREATE INDEX admin_log_created_idx ON public.admin_log USING btree (created_at DESC);

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."admin_log" TO "service_role";

REVOKE ALL ON TABLE "public"."admin_log" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."admin_log" TO "postgres";

REVOKE ALL ON TABLE "public"."admin_log" FROM "anon", "authenticated";
