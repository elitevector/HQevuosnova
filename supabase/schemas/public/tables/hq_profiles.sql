CREATE TABLE "public"."hq_profiles" (
  "id"           uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "user_id"      uuid                     NOT NULL,
  "discord_id"   text                     NOT NULL DEFAULT ''::text,
  "discord_name" text                     NOT NULL DEFAULT ''::text,
  "name"         text                     NOT NULL,
  "roblox"       text                     NOT NULL DEFAULT ''::text,
  "role"         text                     NOT NULL DEFAULT 'cadet'::text,
  "unit"         text                     NOT NULL DEFAULT ''::text,
  "rank_id"      uuid,
  "status"       text                     NOT NULL DEFAULT 'active'::text,
  "avatar_kind"  text                     NOT NULL DEFAULT 'none'::text,
  "avatar_id"    uuid,
  "avatar_data"  text                     NOT NULL DEFAULT ''::text,
  "avatar_thumb" text                     NOT NULL DEFAULT ''::text,
  "bio"          text                     NOT NULL DEFAULT ''::text,
  "staff_notes"  text                     NOT NULL DEFAULT ''::text,
  "code_id"      uuid,
  "joined_at"    timestamp with time zone NOT NULL DEFAULT now(),
  "created_at"   timestamp with time zone NOT NULL DEFAULT now(),
  "updated_at"   timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "hq_profiles_avatar_id_fkey" FOREIGN KEY (avatar_id) REFERENCES public.hq_avatars(id) ON DELETE SET NULL,
  CONSTRAINT "hq_profiles_avatar_kind_check" CHECK ((avatar_kind = ANY (ARRAY['none'::text, 'preset'::text, 'upload'::text, 'url'::text]))),
  CONSTRAINT "hq_profiles_pkey" PRIMARY KEY (id),
  CONSTRAINT "hq_profiles_role_check" CHECK ((role = ANY (ARRAY['cadet'::text, 'soldier'::text, 'officer'::text, 'commander'::text, 'director'::text, 'admin'::text]))),
  CONSTRAINT "hq_profiles_status_check" CHECK ((status = ANY (ARRAY['active'::text, 'reserve'::text, 'discharged'::text]))),
  CONSTRAINT "hq_profiles_user_id_key" UNIQUE (user_id),
  CONSTRAINT "hq_profiles_rank_id_fkey" FOREIGN KEY (rank_id) REFERENCES public.hq_ranks(id) ON DELETE SET NULL
);

ALTER TABLE "public"."hq_profiles"
  ENABLE ROW LEVEL SECURITY;

CREATE INDEX hq_profiles_role_idx ON public.hq_profiles USING btree (ROLE);
CREATE INDEX IF NOT EXISTS hq_profiles_avatar_id_idx ON public.hq_profiles (avatar_id) WHERE avatar_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS hq_profiles_rank_id_idx ON public.hq_profiles (rank_id) WHERE rank_id IS NOT NULL;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_profiles" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_profiles" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_profiles" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_profiles" FROM "anon", "authenticated";
