CREATE TABLE "public"."settings" (
  "id"               integer                  NOT NULL DEFAULT 1,
  "recruitment_open" boolean                  NOT NULL DEFAULT false,
  "closed_message"   text                     NOT NULL DEFAULT 'Набор в EVU временно закрыт. Подача заявок недоступна.'::text,
  "success_message"  text                     NOT NULL DEFAULT 'Ваша заявка принята и передана на рассмотрение. Ожидайте решения администрации.'::text,
  "rules_text"       text                     NOT NULL DEFAULT 'Требования к кандидатам определяются руководством EVU.
Заявка заполняется полностью и честно.
Для подачи нужен аккаунт Discord.
Повторная подача возможна через 14 дней после отправки.'::text,
  "min_age"          integer                  NOT NULL DEFAULT 0,
  "notify_new"       boolean                  NOT NULL DEFAULT true,
  "notify_accepted"  boolean                  NOT NULL DEFAULT true,
  "notify_rejected"  boolean                  NOT NULL DEFAULT true,
  "notify_toggle"    boolean                  NOT NULL DEFAULT true,
  "notify_error"     boolean                  NOT NULL DEFAULT true,
  "updated_at"       timestamp with time zone NOT NULL DEFAULT now(),
  "updated_by"       text,
  CONSTRAINT "settings_id_check" CHECK ((id = 1)),
  CONSTRAINT "settings_min_age_check" CHECK (((min_age >= 0) AND (min_age <= 99))),
  CONSTRAINT "settings_pkey" PRIMARY KEY (id)
);

ALTER TABLE "public"."settings"
  ENABLE ROW LEVEL SECURITY;

CREATE POLICY "settings are public read" ON "public"."settings"
  FOR SELECT
  TO "anon", "authenticated"
  USING (true);

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."settings" TO "service_role";

REVOKE ALL ON TABLE "public"."settings" FROM "anon";

GRANT SELECT ON TABLE "public"."settings" TO "anon";

REVOKE ALL ON TABLE "public"."settings" FROM "authenticated";

GRANT SELECT ON TABLE "public"."settings" TO "authenticated";

REVOKE ALL ON TABLE "public"."settings" FROM "postgres";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "public"."settings" TO "postgres";
