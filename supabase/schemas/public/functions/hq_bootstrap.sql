CREATE OR REPLACE FUNCTION public.hq_bootstrap()
  RETURNS text
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare c text;
begin
  if exists (select 1 from hq_profiles where role = 'director') then return 'Директор уже создан, новый код не нужен.'; end if;
  -- A hashed invite cannot be recovered. Revoke any previous unclaimed bootstrap
  -- invites and issue a fresh one-time code to the authorized service caller.
  update hq_codes set revoked = true
  where role = 'director' and not revoked and uses < max_uses
    and (expires_at is null or expires_at > now());
  c := hq_gen_code();
  insert into hq_codes (code, code_hash, role, label, expires_at, created_by_name)
  values ('EVU-****-****-' || right(replace(c, '-', ''), 4),
          encode(extensions.digest(replace(c, '-', ''), 'sha256'), 'hex'),
          'director', 'Первый директор', now() + interval '7 days', 'SQL');
  return c;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_bootstrap"() TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_bootstrap"() FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_bootstrap"() TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_bootstrap"() FROM PUBLIC, "anon", "authenticated";
