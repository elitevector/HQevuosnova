CREATE OR REPLACE FUNCTION public.hq_me()
  RETURNS public.hq_profiles
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
  select * from hq_profiles where user_id = auth.uid() limit 1 $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_me"() TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_me"() FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_me"() TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_me"() FROM PUBLIC, "anon", "authenticated";
