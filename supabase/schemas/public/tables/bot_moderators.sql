CREATE TABLE "public"."bot_moderators" (
  "user_id"    text                     NOT NULL,
  "username"   text                     NOT NULL,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "bot_moderators_pkey" PRIMARY KEY (user_id)
);

ALTER TABLE "public"."bot_moderators"
  ENABLE ROW LEVEL SECURITY;

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."bot_moderators" TO "service_role";

REVOKE ALL ON TABLE "public"."bot_moderators" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."bot_moderators" TO "postgres";

REVOKE ALL ON TABLE "public"."bot_moderators" FROM "anon", "authenticated";
