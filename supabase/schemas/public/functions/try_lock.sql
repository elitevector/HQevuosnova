CREATE OR REPLACE FUNCTION public.try_lock (
  p_discord text,
  p_days    integer
)
  RETURNS timestamp WITH time zone
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public'
  AS $function$
declare r timestamptz;
begin
  insert into submission_locks (discord_id, locked_until)
  values (p_discord, now() + make_interval(days => p_days))
  on conflict (discord_id) do update set locked_until = excluded.locked_until
  where submission_locks.locked_until <= now()
  returning locked_until into r;
  return r;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."try_lock"(text, integer) TO "service_role";

REVOKE ALL ON FUNCTION "public"."try_lock"(text, integer) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."try_lock"(text, integer) TO "postgres";

REVOKE ALL ON FUNCTION "public"."try_lock"(text, integer) FROM PUBLIC, "anon", "authenticated";
