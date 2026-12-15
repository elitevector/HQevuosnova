CREATE TABLE "public"."hq_medals" (
  "id"          uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "name"        text                     NOT NULL,
  "description" text                     NOT NULL DEFAULT ''::text,
  "glyph"       text                     NOT NULL DEFAULT 'star'::text,
  "color"       text                     NOT NULL DEFAULT '#d9d9d9'::text,
  "image_url"   text                     NOT NULL DEFAULT ''::text,
  "tier"        integer                  NOT NULL DEFAULT 1,
  "sort"        integer                  NOT NULL DEFAULT 0,
  "created_at"  timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "hq_medals_pkey" PRIMARY KEY (id),
  CONSTRAINT "hq_medals_tier_check" CHECK (((tier >= 1) AND (tier <= 5)))
);

ALTER TABLE "public"."hq_medals"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_medals" TO "service_role";

REVOKE ALL ON TABLE "public"."hq_medals" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."hq_medals" TO "postgres";

REVOKE ALL ON TABLE "public"."hq_medals" FROM "anon", "authenticated";
