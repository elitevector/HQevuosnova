CREATE OR REPLACE FUNCTION public.hq_logw (
  actor  text,
  act    text,
  target text,
  det    jsonb DEFAULT '{}'::jsonb
)
  RETURNS void
  LANGUAGE sql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
  insert into hq_log(actor, action, target, details) values (left(coalesce(actor,''),80), act, left(coalesce(target,''),120), coalesce(det,'{}'::jsonb)) $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_logw"(text, text, text, jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_logw"(text, text, text, jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_logw"(text, text, text, jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_logw"(text, text, text, jsonb) FROM PUBLIC, "anon", "authenticated";
