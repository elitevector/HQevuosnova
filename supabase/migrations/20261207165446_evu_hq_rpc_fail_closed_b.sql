-- Fail closed for authenticated users without an EVU HQ profile.
-- Also prevent members from reading violation records based only on an unverified Roblox name.
-- Role and profile checks are enforced inside SECURITY DEFINER functions, not only in the UI.

CREATE OR REPLACE FUNCTION public.hq_profile_delete (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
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

CREATE OR REPLACE FUNCTION public.hq_profile_update (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; pt jsonb := coalesce(p->'patch', '{}'::jsonb); nr text; nk text; ka text;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  -- Serialize all role changes with director deletions so the last-director invariant cannot race.
  if pt ? 'role' then
    perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('evu-hq:director-count', 0));
  end if;
  select * into t from hq_profiles where id = nullif(p->>'id','')::uuid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  if pt ? 'role' then
    nr := pt->>'role';
    if nr is null or nr not in ('cadet','soldier','officer','commander','director','admin') then return hq_err('bad_request','Неизвестная роль.'); end if;
    if t.role = 'director' and nr <> 'director' and (select count(*) from hq_profiles where role = 'director') < 2 then
      return hq_err('last_director','Нельзя снять последнего директора.');
    end if;
  end if;
  if pt ? 'status' and coalesce(pt->>'status','') not in ('active','reserve','discharged') then return hq_err('bad_request','Неизвестный статус.'); end if;
  if pt ? 'name' and length(btrim(coalesce(pt->>'name',''))) < 2 then return hq_err('bad_request','Имя от 2 символов.'); end if;
  if pt ? 'avatar_kind' then
    ka := pt->>'avatar_kind';
    if ka is null or ka not in ('none','preset','upload','url') then return hq_err('bad_request','Неизвестный тип аватарки.'); end if;
    if ka = 'upload' and ((pt->>'avatar_data') !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' or length(pt->>'avatar_data') > 40000) then return hq_err('bad_avatar','Нужна картинка PNG, JPEG или WEBP до 30 КБ.'); end if;
    if ka = 'url' and ((pt->>'avatar_data') !~ '^https://[^\s]+$' or length(pt->>'avatar_data') > 500) then return hq_err('bad_avatar','Нужна ссылка https:// на картинку.'); end if;
  end if;
  update hq_profiles set
    name = case when pt ? 'name' then left(btrim(pt->>'name'), 40) else name end,
    roblox = case when pt ? 'roblox' then left(btrim(pt->>'roblox'), 40) else roblox end,
    discord_name = case when pt ? 'discord_name' then left(coalesce(pt->>'discord_name',''), 80) else discord_name end,
    role = case when pt ? 'role' then pt->>'role' else role end,
    unit = case when pt ? 'unit' then left(btrim(coalesce(pt->>'unit','')), 40) else unit end,
    rank_id = case when pt ? 'rank_id' then (select r.id from hq_ranks r where r.id = nullif(pt->>'rank_id','')::uuid) else rank_id end,
    status = case when pt ? 'status' then pt->>'status' else status end,
    bio = case when pt ? 'bio' then left(coalesce(pt->>'bio',''), 1000) else bio end,
    staff_notes = case when pt ? 'staff_notes' then left(coalesce(pt->>'staff_notes',''), 3000) else staff_notes end,
    joined_at = case when pt ? 'joined_at' then coalesce(nullif(pt->>'joined_at','')::timestamptz, joined_at) else joined_at end,
    avatar_kind = case when pt ? 'avatar_kind' then pt->>'avatar_kind' else avatar_kind end,
    avatar_id = case when pt ? 'avatar_kind' then (case when pt->>'avatar_kind' = 'preset' then (select a.id from hq_avatars a where a.id = nullif(pt->>'avatar_id','')::uuid) else null end) else avatar_id end,
    avatar_data = case when pt ? 'avatar_kind' then (case when pt->>'avatar_kind' in ('upload','url') then pt->>'avatar_data' else '' end) else avatar_data end,
    updated_at = now()
  where id = t.id;
  perform hq_logw(me.name, 'profile_edit', t.name, jsonb_build_object('fields', (select jsonb_agg(k) from jsonb_object_keys(pt) k)));
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_settings_set (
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
  update hq_settings set
    allow_upload = case when p ? 'allow_upload' then coalesce((p->>'allow_upload')::boolean, allow_upload) else allow_upload end,
    allow_url = case when p ? 'allow_url' then coalesce((p->>'allow_url')::boolean, allow_url) else allow_url end,
    roster_for_members = case when p ? 'roster_for_members' then coalesce((p->>'roster_for_members')::boolean, roster_for_members) else roster_for_members end
  where id = 1;
  perform hq_logw(me.name, 'settings', '', p);
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_text_save (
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
  if length(coalesce(p->>'key','')) not between 1 and 100 or length(coalesce(p->>'value','')) > 5000 then return hq_err('bad_request','Слишком длинный текст.'); end if;
  if coalesce((p->>'reset')::boolean, false) then delete from evu_texts where site = 'hq' and key = p->>'key';
  else insert into evu_texts (site, key, value) values ('hq', p->>'key', coalesce(p->>'value',''))
       on conflict (site, key) do update set value = excluded.value, updated_at = now(); end if;
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_viol_delete (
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
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  delete from hq_violations where id = nullif(p->>'id','')::uuid;
  perform hq_logw(me.name, 'violation_delete', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_viol_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); q text := lower(btrim(coalesce(p->>'q','')));
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(to_jsonb(v) order by v.created_at desc) from (
      select * from hq_violations where (nullif(p->>'status','') is null or status = p->>'status')
        and (q = '' or lower(roblox) like '%' || q || '%' or lower(rule) like '%' || q || '%')
      order by created_at desc limit 500) v), '[]'));
end $function$;

CREATE OR REPLACE FUNCTION public.hq_viol_save (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); vid uuid := nullif(p->>'id','')::uuid; rb text := left(btrim(coalesce(p->>'roblox','')), 40);
        sev int := coalesce(nullif(p->>'severity','')::int, 1); stt text := coalesce(nullif(p->>'status',''), 'open'); ev text := btrim(coalesce(p->>'evidence_url',''));
        pid uuid := nullif(p->>'profile_id','')::uuid; r uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  if length(rb) < 3 then return hq_err('bad_request','Укажи ник нарушителя в Roblox.'); end if;
  if sev not between 1 and 5 or stt not in ('open','resolved','appealed') then return hq_err('bad_request','Неверная тяжесть или статус.'); end if;
  if ev <> '' and (ev !~ '^https://[^\s]+$' or length(ev) > 500) then return hq_err('bad_request','Ссылка на доказательство должна начинаться с https://'); end if;
  if pid is not null and not exists (select 1 from hq_profiles where id = pid) then pid := null; end if;
  if vid is null then
    insert into hq_violations (roblox, profile_id, rule, description, severity, status, evidence_url, created_by_name)
    values (rb, pid, left(coalesce(p->>'rule',''), 200), left(coalesce(p->>'description',''), 3000), sev, stt, ev, me.name) returning id into r;
  else
    update hq_violations set roblox = rb, profile_id = pid, rule = left(coalesce(p->>'rule',''), 200), description = left(coalesce(p->>'description',''), 3000),
      severity = sev, status = stt, evidence_url = ev,
      resolved_at = case when stt = 'resolved' then coalesce(resolved_at, now()) else null end,
      resolved_by_name = case when stt = 'resolved' then coalesce(resolved_by_name, me.name) else null end
    where id = vid returning id into r;
    if r is null then return hq_err('not_found','Запись не найдена.'); end if;
  end if;
  perform hq_logw(me.name, 'violation', rb, jsonb_build_object('id', r, 'status', stt));
  return jsonb_build_object('ok', true, 'id', r);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_profile_get (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; selfv boolean; staff boolean; dir boolean;
        prof jsonb; ev jsonb; vi jsonb; tid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  begin tid := coalesce(nullif(p->>'id','')::uuid, me.id); exception when others then return hq_err('bad_request','Некорректный id.'); end;
  select * into t from hq_profiles where id = tid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  selfv := t.id = me.id; dir := me.role = 'director'; staff := hq_level(me.role) >= 3;
  if t.role = 'admin' and not (selfv or dir) then return hq_err('not_found','Личное дело не найдено.'); end if;

  prof := to_jsonb(t) - 'user_id' - 'code_id';
  if not (staff and not selfv) and not dir then prof := prof - 'staff_notes'; end if;
  if not (staff or selfv or me.role = 'admin') then prof := prof - 'discord_id' - 'discord_name'; end if;
  prof := prof || jsonb_build_object('rank', (select jsonb_build_object('id', r.id, 'name', r.name, 'color', r.color, 'sort', r.sort, 'unit', r.unit)
                                              from hq_ranks r where r.id = t.rank_id));

  if me.role = 'admin' and not selfv then
    ev := '[]'::jsonb;
  else
    select coalesce(jsonb_agg(jsonb_build_object('id', e.id, 'kind', e.kind, 'title', e.title, 'body', e.body, 'severity', e.severity,
        'expires_at', e.expires_at, 'revoked', e.revoked, 'revoked_by', e.revoked_by, 'revoked_at', e.revoked_at,
        'issued_by_name', e.issued_by_name, 'issued_at', e.issued_at, 'medal_id', e.medal_id, 'punish_id', e.punish_id,
        'active', (e.kind = 'punishment' and not e.revoked and (e.expires_at is null or e.expires_at > now())),
        'medal', (select jsonb_build_object('name', m.name, 'glyph', m.glyph, 'color', m.color, 'image_url', m.image_url, 'tier', m.tier, 'description', m.description) from hq_medals m where m.id = e.medal_id),
        'ptype', (select jsonb_build_object('name', x.name, 'color', x.color) from hq_punish_types x where x.id = e.punish_id))
      order by e.issued_at desc), '[]'::jsonb) into ev
    from hq_events e
    where e.profile_id = t.id
      and (dir
           or (selfv and e.kind <> 'staff_note')
           or (staff and not selfv)
           or (not selfv and not staff and e.kind in ('join','promotion','demotion','medal','note') and not e.revoked));
  end if;

  -- A member may view only violations explicitly linked to their profile.
  -- Roblox names supplied during claim are not proof of account ownership.
  if selfv then
    select coalesce(jsonb_agg(to_jsonb(v) order by v.created_at desc), '[]'::jsonb) into vi
    from hq_violations v where v.profile_id = t.id;
  elsif me.role in ('admin','director') then
    select coalesce(jsonb_agg(to_jsonb(v) order by v.created_at desc), '[]'::jsonb) into vi
    from hq_violations v
    where v.profile_id = t.id or (t.roblox <> '' and lower(v.roblox) = lower(t.roblox));
  else
    vi := '[]'::jsonb;
  end if;

  return jsonb_build_object('ok', true, 'profile', prof, 'events', ev, 'violations', vi,
    'can', jsonb_build_object(
      'issue', staff and t.role <> 'admin' and (dir or hq_level(t.role) < hq_level(me.role)),
      'promote', hq_level(me.role) >= 4 and t.role <> 'admin' and (dir or hq_level(t.role) < hq_level(me.role)),
      'self', selfv));
end $function$;

-- CREATE OR REPLACE preserves the existing function ACLs.
