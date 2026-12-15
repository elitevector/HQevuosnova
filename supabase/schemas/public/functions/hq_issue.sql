CREATE OR REPLACE FUNCTION public.hq_issue (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); t public.hq_profiles; k text := p->>'kind'; txt text := left(btrim(coalesce(p->>'text','')), 1000);
        m public.hq_medals; pt public.hq_punish_types; d int; eid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  if hq_level(me.role) < 3 then return hq_err('forbidden','Для этого нужна роль офицера или выше.'); end if;
  select * into t from hq_profiles where id = nullif(p->>'profile_id','')::uuid;
  if t.id is null or t.role = 'admin' then return hq_err('not_found','Личное дело не найдено.'); end if;
  if me.role <> 'director' and (hq_level(t.role) >= hq_level(me.role)) then return hq_err('forbidden','Можно действовать только над теми, кто ниже тебя по роли.'); end if;
  if k = 'medal' then
    select * into m from hq_medals where id = nullif(p->>'ref_id','')::uuid;
    if m.id is null then return hq_err('bad_request','Выбери медаль.'); end if;
    insert into hq_events (profile_id, kind, title, body, medal_id, issued_by, issued_by_name) values (t.id, 'medal', m.name, txt, m.id, me.id, me.name) returning id into eid;
  elsif k = 'punishment' then
    select * into pt from hq_punish_types where id = nullif(p->>'ref_id','')::uuid;
    if pt.id is null then return hq_err('bad_request','Выбери вид наказания.'); end if;
    if length(txt) < 3 then return hq_err('bad_request','Укажи причину (от 3 символов).'); end if;
    d := coalesce(nullif(p->>'days','')::int, pt.days);
    if d is not null and (d < 1 or d > 3650) then return hq_err('bad_request','Срок от 1 до 3650 дней.'); end if;
    insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by, issued_by_name)
    values (t.id, 'punishment', pt.name, txt, pt.id, pt.severity, case when d is null then null else now() + make_interval(days => d) end, me.id, me.name) returning id into eid;
  elsif k in ('note','staff_note') then
    if length(txt) < 2 then return hq_err('bad_request','Напиши текст записи.'); end if;
    insert into hq_events (profile_id, kind, title, body, issued_by, issued_by_name)
    values (t.id, k, case when k = 'note' then 'Запись в деле' else 'Закрытая заметка' end, txt, me.id, me.name) returning id into eid;
  else return hq_err('bad_request','Неизвестный вид записи.'); end if;
  perform hq_logw(me.name, 'issue_' || k, t.name, jsonb_build_object('event', eid));
  return jsonb_build_object('ok', true, 'id', eid);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_issue"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_issue"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_issue"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_issue"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_issue"(jsonb) FROM PUBLIC, "anon";
