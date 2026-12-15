CREATE OR REPLACE FUNCTION public.hq_profile_delete (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); t public.hq_profiles;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  -- Share the same transaction lock used by role changes.
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('evu-hq:director-count', 0));
  select * into t from hq_profiles where id = nullif(p->>'id','')::uuid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  if t.role = 'director' and (select count(*) from hq_profiles where role = 'director') < 2 then return hq_err('last_director','Нельзя удалить последнего директора.'); end if;
  delete from hq_profiles where id = t.id;
  perform hq_logw(me.name, 'profile_delete', t.name);
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_profile_delete"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_delete"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_profile_delete"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_delete"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_profile_delete"(jsonb) FROM PUBLIC, "anon";
