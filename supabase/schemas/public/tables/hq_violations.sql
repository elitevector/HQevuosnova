CREATE TABLE "public"."hq_violations" (
  "id"               uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "roblox"           text                     NOT NULL,
  "profile_id"       uuid,
  "rule"             text                     NOT NULL DEFAULT ''::text,
  "description"      text                     NOT NULL DEFAULT ''::text,
  "severity"         integer                  NOT NULL DEFAULT 1,
  "status"           text                     NOT NULL DEFAULT 'open'::text,
  "evidence_url"     text                     NOT NULL DEFAULT ''::text,
  "created_by_name"  text                     NOT NULL DEFAULT ''::text,
  "created_at"       timestamp with time zone NOT NULL DEFAULT now(),
  "resolved_at"      timestamp with time zone,
  "resolved_by_name" text,
  CONSTRAINT "hq_violations_pkey" PRIMARY KEY (id),
  CONSTRAINT "hq_violations_profile_id_fkey" FOREIGN KEY (profile_id) REFERENCES public.hq_profiles(id) ON DELETE SET NULL,
  CONSTRAINT "hq_violations_severity_check" CHECK (((severity >= 1) AND (severity <= 5))),
  CONSTRAINT "hq_violations_status_check" CHECK ((status = ANY (ARRAY['open'::text, 'resolved'::text, 'appealed'::text])))
);

ALTER TABLE "public"."hq_violations"
  ENABLE ROW LEVEL SECURITY;

CREATE INDEX hq_viol_roblox_idx ON public.hq_violations USING btree (lower(roblox));
CREATE INDEX IF NOT EXISTS hq_violations_profile_id_idx ON public.hq_violations (profile_id) WHERE profile_id IS NOT NULL;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_violations" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_violations" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_violations" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_violations" FROM "anon", "authenticated";
