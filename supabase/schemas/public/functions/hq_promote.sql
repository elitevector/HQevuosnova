CREATE OR REPLACE FUNCTION public.hq_promote (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); t public.hq_profiles; nr public.hq_ranks; orr public.hq_ranks; kind text; u text;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  if hq_level(me.role) < 4 then return hq_err('forbidden','Повышать может командир или директор.'); end if;
  select * into t from hq_profiles where id = nullif(p->>'profile_id','')::uuid;
  if t.id is null or t.role = 'admin' then return hq_err('not_found','Личное дело не найдено.'); end if;
  if me.role <> 'director' and hq_level(t.role) >= hq_level(me.role) then return hq_err('forbidden','Можно действовать только над теми, кто ниже тебя по роли.'); end if;
  select * into nr from hq_ranks where id = nullif(p->>'rank_id','')::uuid;
  if nr.id is null then return hq_err('bad_request','Выбери звание.'); end if;
  select * into orr from hq_ranks where id = t.rank_id;
  u := coalesce(nullif(btrim(p->>'unit'), ''), t.unit);
  if nr.unit <> '' and nr.unit <> u then return hq_err('bad_request','Звание не относится к выбранному подразделению.'); end if;
  kind := case when orr.id is null or nr.sort >= orr.sort then 'promotion' else 'demotion' end;
  update hq_profiles set rank_id = nr.id, unit = left(u, 40), updated_at = now() where id = t.id;
  insert into hq_events (profile_id, kind, title, body, issued_by, issued_by_name)
  values (t.id, kind, coalesce(orr.name, 'Без звания') || ' → ' || nr.name, left(btrim(coalesce(p->>'text','')), 1000), me.id, me.name);
  perform hq_logw(me.name, kind, t.name, jsonb_build_object('from', orr.name, 'to', nr.name));
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_promote"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_promote"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_promote"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_promote"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_promote"(jsonb) FROM PUBLIC, "anon";
