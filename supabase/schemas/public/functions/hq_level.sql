CREATE OR REPLACE FUNCTION public.hq_level (
  r text
)
  RETURNS integer
  LANGUAGE sql
  IMMUTABLE
  SET search_path TO 'pg_catalog'
  AS $function$
  select case r when 'cadet' then 1 when 'soldier' then 2 when 'officer' then 3 when 'commander' then 4 when 'director' then 5 else 0 end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_level"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_level"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_level"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_level"(text) FROM PUBLIC, "anon", "authenticated";
