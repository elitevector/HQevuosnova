CREATE OR REPLACE FUNCTION public.hq_ok_glyph (
  g text
)
  RETURNS boolean
  LANGUAGE sql
  IMMUTABLE
  SET search_path TO 'pg_catalog'
  AS $function$
  select g = any (array['logo','initials','star','chevron','shield','skull','cross','diamond','bolt','atom','crown','eye']) $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_ok_glyph"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_ok_glyph"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_ok_glyph"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_ok_glyph"(text) FROM PUBLIC, "anon", "authenticated";
