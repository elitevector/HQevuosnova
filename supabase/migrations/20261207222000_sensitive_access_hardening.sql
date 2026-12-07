-- Fail closed when optional settings rows are absent and audit access-code reads.
-- This is branch-only until separately applied to Production.

CREATE OR REPLACE FUNCTION public.hq_roster (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings; staff boolean;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  select * into st from hq_settings where id = 1;
  staff := hq_level(me.role) >= 3 or me.role = 'admin';
  if not coalesce(st.roster_for_members, false) and not staff then return hq_err('forbidden','Состав скрыт настройками.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object('id', x.id, 'name', x.name, 'roblox', x.roblox, 'role', x.role, 'unit', x.unit,
        'status', x.status, 'rank_id', x.rank_id, 'avatar_kind', x.avatar_kind, 'avatar_id', x.avatar_id, 'avatar_data', x.avatar_data,
        'medals', (select count(*) from hq_events e where e.profile_id = x.id and e.kind = 'medal' and not e.revoked),
        'punish', case when staff then (select count(*) from hq_events e where e.profile_id = x.id and e.kind = 'punishment' and not e.revoked
                     and (e.expires_at is null or e.expires_at > now())) else null end)
      order by hq_level(x.role) desc, (select sort from hq_ranks r where r.id = x.rank_id) desc nulls last, x.name)
    from hq_profiles x where x.role <> 'admin' or (me.role = 'director' and coalesce((p->>'all')::boolean, false))), '[]'));
end $function$;

CREATE OR REPLACE FUNCTION public.hq_update_own (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings; k text; d text; aid uuid; tid uuid; tgt public.hq_profiles;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  select * into st from hq_settings where id = 1;
  tgt := me;
  -- офицеры и выше могут сбросить чужую аватарку (за нарушение), только вниз по иерархии
  if nullif(p->>'id','') is not null and (p->>'id')::uuid <> me.id then
    select * into tgt from hq_profiles where id = (p->>'id')::uuid;
    if tgt.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
    if not (hq_level(me.role) >= 3 and (me.role = 'director' or hq_level(tgt.role) < hq_level(me.role))) then return hq_err('forbidden','Недостаточно прав.'); end if;
    if (p->>'avatar_kind') is distinct from 'none' and me.role <> 'director' then return hq_err('forbidden','Чужую аватарку можно только сбросить.'); end if;
  end if;
  if p ? 'bio' then
    if tgt.id <> me.id and me.role <> 'director' then return hq_err('forbidden','Чужое описание правит директор.'); end if;
    update hq_profiles set bio = left(coalesce(p->>'bio',''), 1000), updated_at = now() where id = tgt.id;
  end if;
  if p ? 'avatar_kind' then
    k := p->>'avatar_kind';
    if k = 'none' then
      update hq_profiles set avatar_kind = 'none', avatar_id = null, avatar_data = '', updated_at = now() where id = tgt.id;
    elsif k = 'preset' then
      aid := nullif(p->>'avatar_id','')::uuid;
      if not exists (select 1 from hq_avatars where id = aid) then return hq_err('bad_avatar','Такой аватарки нет.'); end if;
      update hq_profiles set avatar_kind = 'preset', avatar_id = aid, avatar_data = '', updated_at = now() where id = tgt.id;
    elsif k = 'upload' then
      d := coalesce(p->>'avatar_data','');
      if not coalesce(st.allow_upload, false) and me.role <> 'director' then return hq_err('forbidden','Загрузка аватарок отключена.'); end if;
      if d !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' or length(d) > 40000 then return hq_err('bad_avatar','Нужна картинка PNG, JPEG или WEBP до 30 КБ.'); end if;
      update hq_profiles set avatar_kind = 'upload', avatar_id = null, avatar_data = d, updated_at = now() where id = tgt.id;
    elsif k = 'url' then
      d := btrim(coalesce(p->>'avatar_data',''));
      if not coalesce(st.allow_url, false) and me.role <> 'director' then return hq_err('forbidden','Аватарки по ссылке отключены.'); end if;
      if d !~ '^https://[^\s]+$' or length(d) > 500 then return hq_err('bad_avatar','Нужна ссылка https:// на картинку.'); end if;
      update hq_profiles set avatar_kind = 'url', avatar_id = null, avatar_data = d, updated_at = now() where id = tgt.id;
    else return hq_err('bad_avatar','Неизвестный тип аватарки.'); end if;
  end if;
  return jsonb_build_object('ok', true);
end $function$;

CREATE OR REPLACE FUNCTION public.hq_code_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); items jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  select coalesce(jsonb_agg(to_jsonb(c) - 'code_norm' order by c.created_at desc), '[]'::jsonb)
  into items
  from (select * from hq_codes order by created_at desc limit 500) c;
  perform hq_logw(me.name, 'code_list', '', jsonb_build_object('count', jsonb_array_length(items)));
  return jsonb_build_object('ok', true, 'items', items);
end $function$;

-- CREATE OR REPLACE preserves the existing function ACLs.
