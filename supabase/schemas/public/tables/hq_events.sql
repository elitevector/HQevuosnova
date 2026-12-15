CREATE TABLE "public"."hq_events" (
  "id"             uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "profile_id"     uuid                     NOT NULL,
  "kind"           text                     NOT NULL,
  "title"          text                     NOT NULL DEFAULT ''::text,
  "body"           text                     NOT NULL DEFAULT ''::text,
  "medal_id"       uuid,
  "punish_id"      uuid,
  "severity"       integer,
  "expires_at"     timestamp with time zone,
  "revoked"        boolean                  NOT NULL DEFAULT false,
  "revoked_by"     text,
  "revoked_at"     timestamp with time zone,
  "issued_by"      uuid,
  "issued_by_name" text                     NOT NULL DEFAULT ''::text,
  "issued_at"      timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "hq_events_kind_check"
    CHECK ((kind = ANY (ARRAY['join'::text, 'promotion'::text, 'demotion'::text, 'medal'::text, 'punishment'::text, 'note'::text, 'staff_note'::text]))),
  CONSTRAINT "hq_events_pkey" PRIMARY KEY (id),
  CONSTRAINT "hq_events_medal_id_fkey" FOREIGN KEY (medal_id) REFERENCES public.hq_medals(id) ON DELETE SET NULL,
  CONSTRAINT "hq_events_profile_id_fkey" FOREIGN KEY (profile_id) REFERENCES public.hq_profiles(id) ON DELETE CASCADE,
  CONSTRAINT "hq_events_punish_id_fkey" FOREIGN KEY (punish_id) REFERENCES public.hq_punish_types(id) ON DELETE SET NULL
);

ALTER TABLE "public"."hq_events"
  ENABLE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS hq_events_profile_idx ON public.hq_events USING btree (profile_id, issued_at DESC);
CREATE INDEX IF NOT EXISTS hq_events_medal_id_idx ON public.hq_events (medal_id) WHERE medal_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS hq_events_punish_id_idx ON public.hq_events (punish_id) WHERE punish_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS hq_events_active_medal_profile_idx ON public.hq_events (profile_id) WHERE kind = 'medal' AND revoked = false;
CREATE INDEX IF NOT EXISTS hq_events_active_punish_profile_idx ON public.hq_events (profile_id, expires_at) WHERE kind = 'punishment' AND revoked = false;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_events" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_events" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_events" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_events" FROM "anon", "authenticated";
