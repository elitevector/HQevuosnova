CREATE OR REPLACE FUNCTION public.hq_bootstrap()
  RETURNS text
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare c text;
begin
  if exists (select 1 from hq_profiles where role = 'director') then return 'Директор уже создан, новый код не нужен.'; end if;
  select code into c from hq_codes where role = 'director' and not revoked and uses < max_uses and (expires_at is null or expires_at > now()) limit 1;
  if c is not null then return c; end if;
  c := hq_gen_code();
  insert into hq_codes (code, code_norm, role, label, expires_at, created_by_name) values (c, replace(c, '-', ''), 'director', 'Первый директор', now() + interval '7 days', 'SQL');
  return c;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_bootstrap"() TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_bootstrap"() FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_bootstrap"() TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_bootstrap"() FROM PUBLIC, "anon", "authenticated";
