CREATE TABLE "public"."applications" (
  "id"           uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "created_at"   timestamp with time zone NOT NULL DEFAULT now(),
  "discord_id"   text                     NOT NULL,
  "discord_name" text                     NOT NULL,
  "roblox"       text                     NOT NULL,
  "answers"      jsonb                    NOT NULL,
  "status"       text                     NOT NULL DEFAULT 'new'::text,
  "notes"        jsonb                    NOT NULL DEFAULT '[]'::jsonb,
  "role_status"  text                     NOT NULL DEFAULT 'none'::text,
  "role_error"   text                     NOT NULL DEFAULT ''::text,
  "reviewed_by"  text,
  "reviewed_at"  timestamp with time zone,
  "source"       text                     NOT NULL DEFAULT 'web'::text,
  CONSTRAINT "applications_pkey" PRIMARY KEY (id),
  CONSTRAINT "applications_role_status_check" CHECK ((role_status = ANY (ARRAY['none'::text, 'granted'::text, 'failed'::text, 'pending'::text]))),
  CONSTRAINT "applications_status_check" CHECK ((status = ANY (ARRAY['new'::text, 'review'::text, 'accepted'::text, 'rejected'::text, 'info'::text])))
);

ALTER TABLE "public"."applications"
  ENABLE ROW LEVEL SECURITY;

CREATE INDEX applications_created_idx ON public.applications USING btree (created_at DESC);

CREATE INDEX applications_discord_idx ON public.applications USING btree (discord_id);

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."applications" TO "service_role";

REVOKE ALL ON TABLE "public"."applications" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."applications" TO "postgres";

REVOKE ALL ON TABLE "public"."applications" FROM "anon", "authenticated";
