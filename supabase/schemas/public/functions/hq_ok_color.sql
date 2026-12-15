CREATE OR REPLACE FUNCTION public.hq_ok_color (
  c text
)
  RETURNS boolean
  LANGUAGE sql
  IMMUTABLE
  SET search_path TO 'pg_catalog'
  AS $function$ select c ~ '^#[0-9a-fA-F]{6}$' $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_ok_color"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_ok_color"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_ok_color"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_ok_color"(text) FROM PUBLIC, "anon", "authenticated";
