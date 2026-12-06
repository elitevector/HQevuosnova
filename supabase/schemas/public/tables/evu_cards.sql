CREATE TABLE "public"."evu_cards" (
  "id"         uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "site"       text                     NOT NULL,
  "section"    text                     NOT NULL,
  "title"      text                     NOT NULL DEFAULT ''::text,
  "body"       text                     NOT NULL DEFAULT ''::text,
  "tag"        text                     NOT NULL DEFAULT ''::text,
  "image_url"  text                     NOT NULL DEFAULT ''::text,
  "sort"       integer                  NOT NULL DEFAULT 0,
  "visible"    boolean                  NOT NULL DEFAULT true,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "evu_cards_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."evu_cards"
  ENABLE ROW LEVEL SECURITY;

CREATE POLICY "evu_cards_read" ON "public"."evu_cards"
  FOR SELECT
  TO "anon", "authenticated"
  USING (visible);

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_cards" TO "service_role";

REVOKE ALL ON TABLE "public"."evu_cards" FROM "anon";

GRANT SELECT ON TABLE "public"."evu_cards" TO "anon";

REVOKE ALL ON TABLE "public"."evu_cards" FROM "authenticated";

GRANT SELECT ON TABLE "public"."evu_cards" TO "authenticated";

REVOKE ALL ON TABLE "public"."evu_cards" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_cards" TO "postgres";
