-- Fail closed for authenticated users without an EVU HQ profile.
-- These SECURITY DEFINER RPCs must never treat NULL role comparisons as authorization.

CREATE OR REPLACE FUNCTION public.hq_catalog_delete (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); tb text := p->>'table'; rid uuid := nullif(p->>'id','')::uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if tb = 'ranks' then delete from hq_ranks where id = rid;
  elsif tb = 'medals' then delete from hq_medals where id = rid;
  elsif tb = 'punish' then delete from hq_punish_types where id = rid;
  elsif tb = 'avatars' then delete from hq_avatars where id = rid;
  else return hq_err('bad_request','Неизвестный справочник.'); end if;
  perform hq_logw(me.name, 'catalog_delete_' || tb, coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_catalog_save (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); tb text := p->>'table'; r jsonb := coalesce(p->'row', '{}'::jsonb); rid uuid := nullif(r->>'id','')::uuid; o uuid;
        nm text := left(btrim(coalesce(r->>'name','')), 80);
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if length(nm) < 1 then return hq_err('bad_request','Укажи название.'); end if;
  if r ? 'color' and not hq_ok_color(r->>'color') then return hq_err('bad_request','Цвет в формате #RRGGBB.'); end if;
  if r ? 'glyph' and not hq_ok_glyph(r->>'glyph') then return hq_err('bad_request','Неизвестный значок.'); end if;
  if r ? 'image_url' and coalesce(r->>'image_url','') <> '' and ((r->>'image_url') !~ '^https://[^\s]+$' or length(r->>'image_url') > 500) then return hq_err('bad_request','Ссылка на картинку должна начинаться с https://'); end if;
  if tb = 'ranks' then
    if rid is null then insert into hq_ranks (unit, name, short, sort, color) values (left(btrim(coalesce(r->>'unit','')), 40), nm, left(coalesce(r->>'short',''), 10), coalesce(nullif(r->>'sort','')::int, 0), coalesce(nullif(r->>'color',''), '#ffffff')) returning id into o;
    else update hq_ranks set unit = left(btrim(coalesce(r->>'unit','')), 40), name = nm, short = left(coalesce(r->>'short',''), 10), sort = coalesce(nullif(r->>'sort','')::int, 0), color = coalesce(nullif(r->>'color',''), '#ffffff') where id = rid returning id into o; end if;
  elsif tb = 'medals' then
    if rid is null then insert into hq_medals (name, description, glyph, color, image_url, tier, sort) values (nm, left(coalesce(r->>'description',''), 500), coalesce(nullif(r->>'glyph',''), 'star'), coalesce(nullif(r->>'color',''), '#d9d9d9'), coalesce(r->>'image_url',''), least(5, greatest(1, coalesce(nullif(r->>'tier','')::int, 1))), coalesce(nullif(r->>'sort','')::int, 0)) returning id into o;
    else update hq_medals set name = nm, description = left(coalesce(r->>'description',''), 500), glyph = coalesce(nullif(r->>'glyph',''), 'star'), color = coalesce(nullif(r->>'color',''), '#d9d9d9'), image_url = coalesce(r->>'image_url',''), tier = least(5, greatest(1, coalesce(nullif(r->>'tier','')::int, 1))), sort = coalesce(nullif(r->>'sort','')::int, 0) where id = rid returning id into o; end if;
  elsif tb = 'punish' then
    if rid is null then insert into hq_punish_types (name, description, severity, days, color, sort) values (nm, left(coalesce(r->>'description',''), 500), least(5, greatest(1, coalesce(nullif(r->>'severity','')::int, 1))), nullif(r->>'days','')::int, coalesce(nullif(r->>'color',''), '#ff8a8a'), coalesce(nullif(r->>'sort','')::int, 0)) returning id into o;
    else update hq_punish_types set name = nm, description = left(coalesce(r->>'description',''), 500), severity = least(5, greatest(1, coalesce(nullif(r->>'severity','')::int, 1))), days = nullif(r->>'days','')::int, color = coalesce(nullif(r->>'color',''), '#ff8a8a'), sort = coalesce(nullif(r->>'sort','')::int, 0) where id = rid returning id into o; end if;
  elsif tb = 'avatars' then
    if coalesce(r->>'kind','generated') not in ('generated','image') then return hq_err('bad_request','Неизвестный тип аватарки.'); end if;
    if r ? 'bg' and not hq_ok_color(r->>'bg') then return hq_err('bad_request','Цвет фона в формате #RRGGBB.'); end if;
    if r ? 'fg' and not hq_ok_color(r->>'fg') then return hq_err('bad_request','Цвет значка в формате #RRGGBB.'); end if;
    if rid is null then insert into hq_avatars (name, kind, bg, fg, glyph, image_url, sort) values (nm, coalesce(r->>'kind','generated'), coalesce(nullif(r->>'bg',''), '#111111'), coalesce(nullif(r->>'fg',''), '#f0f0f0'), coalesce(nullif(r->>'glyph',''), 'logo'), coalesce(r->>'image_url',''), coalesce(nullif(r->>'sort','')::int, 0)) returning id into o;
    else update hq_avatars set name = nm, kind = coalesce(r->>'kind','generated'), bg = coalesce(nullif(r->>'bg',''), '#111111'), fg = coalesce(nullif(r->>'fg',''), '#f0f0f0'), glyph = coalesce(nullif(r->>'glyph',''), 'logo'), image_url = coalesce(r->>'image_url',''), sort = coalesce(nullif(r->>'sort','')::int, 0) where id = rid returning id into o; end if;
  else return hq_err('bad_request','Неизвестный справочник.'); end if;
  if o is null then return hq_err('not_found','Запись не найдена.'); end if;
  perform hq_logw(me.name, 'catalog_' || tb, nm, jsonb_build_object('id', o));
  return jsonb_build_object('ok', true, 'id', o);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_code_create (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); n int := least(20, greatest(1, coalesce(nullif(p->>'count','')::int, 1))); i int; c text; rk uuid := nullif(p->>'rank_id','')::uuid;
        rl text := coalesce(nullif(p->>'role',''), 'cadet'); un text := left(btrim(coalesce(p->>'unit','')), 40); nrn text := left(btrim(coalesce(p->>'new_rank_name','')), 60);
        meds uuid[]; ex timestamptz; mx int := least(1000, greatest(1, coalesce(nullif(p->>'max_uses','')::int, 1))); out jsonb := '[]'::jsonb; pid uuid := nullif(p->>'punish_id','')::uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if rl not in ('cadet','soldier','officer','commander','director','admin') then return hq_err('bad_request','Неизвестная роль.'); end if;
  if nrn <> '' then
    insert into hq_ranks (unit, name, sort) values (un, nrn, coalesce((select max(sort) from hq_ranks where unit = un), 0) + 1) returning id into rk;
  end if;
  if rk is not null and not exists (select 1 from hq_ranks where id = rk) then rk := null; end if;
  select coalesce(array_agg(m.id), '{}') into meds from hq_medals m where m.id::text in (select jsonb_array_elements_text(coalesce(p->'medal_ids', '[]'::jsonb)));
  if pid is not null and not exists (select 1 from hq_punish_types where id = pid) then pid := null; end if;
  ex := case when nullif(p->>'expires_days','') is null then null else now() + make_interval(days => least(365, greatest(1, (p->>'expires_days')::int))) end;
  for i in 1..n loop
    c := hq_gen_code();
    insert into hq_codes (code, code_norm, role, unit, rank_id, name_hint, lock_name, roblox_hint, avatar_id, medal_ids, punish_id, punish_text, start_note, label, expires_at, max_uses, created_by_name)
    values (c, replace(c, '-', ''), rl, un, rk, left(btrim(coalesce(p->>'name_hint','')), 40), coalesce((p->>'lock_name')::boolean, false), left(btrim(coalesce(p->>'roblox_hint','')), 40),
            (select id from hq_avatars where id = nullif(p->>'avatar_id','')::uuid), meds, pid, left(coalesce(p->>'punish_text',''), 1000),
            left(coalesce(p->>'start_note',''), 1000), left(coalesce(p->>'label',''), 80), ex, mx, me.name);
    out := out || to_jsonb(c);
  end loop;
  perform hq_logw(me.name, 'code_create', rl, jsonb_build_object('count', n));
  return jsonb_build_object('ok', true, 'codes', out);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_code_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((select jsonb_agg(to_jsonb(c) - 'code_norm' order by c.created_at desc) from (select * from hq_codes order by created_at desc limit 500) c), '[]'));
end $function$;

CREATE OR REPLACE FUNCTION public.hq_code_revoke (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if coalesce((p->>'delete')::boolean, false) then delete from hq_codes where id = nullif(p->>'id','')::uuid;
  else update hq_codes set revoked = coalesce((p->>'revoke')::boolean, true) where id = nullif(p->>'id','')::uuid; end if;
  perform hq_logw(me.name, 'code_revoke', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_event_delete (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  delete from hq_events where id = nullif(p->>'id','')::uuid;
  perform hq_logw(me.name, 'event_delete', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_event_save (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); e jsonb := coalesce(p->'event', '{}'::jsonb); eid uuid := nullif(e->>'id','')::uuid; r uuid; kd text := e->>'kind';
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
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

CREATE OR REPLACE FUNCTION public.hq_log_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((select jsonb_agg(to_jsonb(l) order by l.at desc) from (select * from hq_log order by at desc limit least(500, greatest(1, coalesce(nullif(p->>'limit','')::int, 200)))) l), '[]'));
end $function$;

-- CREATE OR REPLACE preserves the existing function ACLs.
