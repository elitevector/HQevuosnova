CREATE TABLE "public"."evu_texts" (
  "site"       text                     NOT NULL,
  "key"        text                     NOT NULL,
  "value"      text                     NOT NULL DEFAULT ''::text,
  "updated_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "evu_texts_pkey" PRIMARY KEY (site, key)
);

ALTER TABLE "public"."evu_texts"
  ENABLE ROW LEVEL SECURITY;

CREATE POLICY "evu_texts_read" ON "public"."evu_texts"
  FOR SELECT
  TO "anon", "authenticated"
  USING (true);

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_texts" TO "service_role";

REVOKE ALL ON TABLE "public"."evu_texts" FROM "anon";

GRANT SELECT ON TABLE "public"."evu_texts" TO "anon";

REVOKE ALL ON TABLE "public"."evu_texts" FROM "authenticated";

GRANT SELECT ON TABLE "public"."evu_texts" TO "authenticated";

REVOKE ALL ON TABLE "public"."evu_texts" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."evu_texts" TO "postgres";
