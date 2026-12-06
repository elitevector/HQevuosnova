CREATE OR REPLACE FUNCTION public.release_lock (
  p_discord text
)
  RETURNS void
  LANGUAGE sql
  SECURITY DEFINER
  SET search_path TO 'public'
  AS $function$ delete from submission_locks where discord_id = p_discord $function$;

GRANT EXECUTE ON FUNCTION "public"."release_lock"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."release_lock"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."release_lock"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."release_lock"(text) FROM PUBLIC, "anon", "authenticated";
