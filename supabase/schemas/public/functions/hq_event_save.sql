CREATE OR REPLACE FUNCTION public.hq_event_save (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); e jsonb := coalesce(p->'event', '{}'::jsonb); eid uuid; r uuid; kd text;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  eid := nullif(e->>'id','')::uuid;
  kd := e->>'kind';
  if kd not in ('join','promotion','demotion','medal','punishment','note','staff_note') then return hq_err('bad_request','Неизвестный вид записи.'); end if;
  if eid is null then
    if not exists (select 1 from hq_profiles where id = nullif(e->>'profile_id','')::uuid) then return hq_err('not_found','Личное дело не найдено.'); end if;
    insert into hq_events (profile_id, kind, title, body, medal_id, punish_id, severity, expires_at, revoked, issued_by_name, issued_at)
    values ((e->>'profile_id')::uuid, kd, left(coalesce(e->>'title',''), 200), left(coalesce(e->>'body',''), 3000),
            (select id from hq_medals where id = nullif(e->>'medal_id','')::uuid), (select id from hq_punish_types where id = nullif(e->>'punish_id','')::uuid),
            nullif(e->>'severity','')::int, nullif(e->>'expires_at','')::timestamptz, coalesce((e->>'revoked')::boolean, false),
            left(coalesce(nullif(e->>'issued_by_name',''), me.name), 80), coalesce(nullif(e->>'issued_at','')::timestamptz, now()))
    returning id into r;
  else
    update hq_events set kind = kd, title = left(coalesce(e->>'title',''), 200), body = left(coalesce(e->>'body',''), 3000),
      medal_id = (select id from hq_medals where id = nullif(e->>'medal_id','')::uuid), punish_id = (select id from hq_punish_types where id = nullif(e->>'punish_id','')::uuid),
      severity = nullif(e->>'severity','')::int, expires_at = nullif(e->>'expires_at','')::timestamptz,
      revoked = coalesce((e->>'revoked')::boolean, false), issued_by_name = left(coalesce(e->>'issued_by_name',''), 80),
      issued_at = coalesce(nullif(e->>'issued_at','')::timestamptz, issued_at)
    where id = eid returning id into r;
    if r is null then return hq_err('not_found','Запись не найдена.'); end if;
  end if;
  perform hq_logw(me.name, 'event_edit', coalesce(e->>'title',''), jsonb_build_object('id', r));
  return jsonb_build_object('ok', true, 'id', r);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_event_save"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_event_save"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_event_save"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_event_save"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_event_save"(jsonb) FROM PUBLIC, "anon";
