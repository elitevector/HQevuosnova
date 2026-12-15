CREATE TABLE "public"."hq_codes" (
  "id"              uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "code"            text                     NOT NULL,
  "code_hash"       text                     NOT NULL,
  "role"            text                     NOT NULL DEFAULT 'cadet'::text,
  "unit"            text                     NOT NULL DEFAULT ''::text,
  "rank_id"         uuid,
  "name_hint"       text                     NOT NULL DEFAULT ''::text,
  "lock_name"       boolean                  NOT NULL DEFAULT false,
  "roblox_hint"     text                     NOT NULL DEFAULT ''::text,
  "avatar_id"       uuid,
  "medal_ids"       uuid[]                   NOT NULL DEFAULT '{}'::uuid[],
  "punish_id"       uuid,
  "punish_text"     text                     NOT NULL DEFAULT ''::text,
  "start_note"      text                     NOT NULL DEFAULT ''::text,
  "label"           text                     NOT NULL DEFAULT ''::text,
  "expires_at"      timestamp with time zone,
  "max_uses"        integer                  NOT NULL DEFAULT 1,
  "uses"            integer                  NOT NULL DEFAULT 0,
  "revoked"         boolean                  NOT NULL DEFAULT false,
  "created_by_name" text                     NOT NULL DEFAULT ''::text,
  "created_at"      timestamp with time zone NOT NULL DEFAULT now(),
  "last_used_at"    timestamp with time zone,
  CONSTRAINT "hq_codes_avatar_id_fkey" FOREIGN KEY (avatar_id) REFERENCES public.hq_avatars(id) ON DELETE SET NULL,
  CONSTRAINT "hq_codes_code_hash_key" UNIQUE (code_hash),
  CONSTRAINT "hq_codes_max_uses_check" CHECK (((max_uses >= 1) AND (max_uses <= 1000))),
  CONSTRAINT "hq_codes_pkey" PRIMARY KEY (id),
  CONSTRAINT "hq_codes_role_check" CHECK ((role = ANY (ARRAY['cadet'::text, 'soldier'::text, 'officer'::text, 'commander'::text, 'director'::text, 'admin'::text]))),
  CONSTRAINT "hq_codes_punish_id_fkey" FOREIGN KEY (punish_id) REFERENCES public.hq_punish_types(id) ON DELETE SET NULL,
  CONSTRAINT "hq_codes_rank_id_fkey" FOREIGN KEY (rank_id) REFERENCES public.hq_ranks(id) ON DELETE SET NULL
);

ALTER TABLE "public"."hq_codes"
  ENABLE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS hq_codes_avatar_id_idx ON public.hq_codes (avatar_id) WHERE avatar_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS hq_codes_punish_id_idx ON public.hq_codes (punish_id) WHERE punish_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS hq_codes_rank_id_idx ON public.hq_codes (rank_id) WHERE rank_id IS NOT NULL;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_codes" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_codes" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_codes" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_codes" FROM "anon", "authenticated";
