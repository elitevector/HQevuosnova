CREATE OR REPLACE FUNCTION public.hq_err (
  c text,
  m text
)
  RETURNS jsonb
  LANGUAGE sql
  IMMUTABLE
  SET search_path TO 'pg_catalog'
  AS $function$
  select jsonb_build_object('ok', false, 'error', c, 'message', m) $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_err"(text, text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_err"(text, text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_err"(text, text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_err"(text, text) FROM PUBLIC, "anon", "authenticated";
