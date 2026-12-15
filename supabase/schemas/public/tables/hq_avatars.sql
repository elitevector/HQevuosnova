CREATE TABLE "public"."hq_avatars" (
  "id"         uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "name"       text                     NOT NULL,
  "kind"       text                     NOT NULL DEFAULT 'generated'::text,
  "bg"         text                     NOT NULL DEFAULT '#111111'::text,
  "fg"         text                     NOT NULL DEFAULT '#f0f0f0'::text,
  "glyph"      text                     NOT NULL DEFAULT 'logo'::text,
  "image_url"  text                     NOT NULL DEFAULT ''::text,
  "sort"       integer                  NOT NULL DEFAULT 0,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "hq_avatars_kind_check" CHECK ((kind = ANY (ARRAY['generated'::text, 'image'::text]))),
  CONSTRAINT "hq_avatars_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."hq_avatars"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_avatars" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_avatars" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_avatars" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_avatars" FROM "anon", "authenticated";
