CREATE OR REPLACE FUNCTION public.hq_revoke (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); e public.hq_events; t public.hq_profiles; rv boolean;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  if hq_level(me.role) < 3 then return hq_err('forbidden','Для этого нужна роль офицера или выше.'); end if;
  rv := coalesce((p->>'revoke')::boolean, true);
  select * into e from hq_events where id = nullif(p->>'event_id','')::uuid;
  if e.id is null then return hq_err('not_found','Запись не найдена.'); end if;
  if e.kind not in ('medal','punishment','note','staff_note') then return hq_err('bad_request','Эту запись отменить нельзя: для званий используй повышение.'); end if;
  select * into t from hq_profiles where id = e.profile_id;
  if me.role <> 'director' then
    if hq_level(t.role) >= hq_level(me.role) then return hq_err('forbidden','Можно действовать только над теми, кто ниже тебя по роли.'); end if;
    if me.role = 'officer' and e.issued_by is distinct from me.id then return hq_err('forbidden','Офицер отменяет только свои записи.'); end if;
  end if;
  update hq_events set revoked = rv, revoked_by = case when rv then me.name else null end, revoked_at = case when rv then now() else null end where id = e.id;
  perform hq_logw(me.name, case when rv then 'revoke' else 'restore' end, t.name, jsonb_build_object('event', e.id, 'kind', e.kind, 'title', e.title));
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_revoke"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_revoke"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_revoke"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_revoke"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_revoke"(jsonb) FROM PUBLIC, "anon";
