-- Deep security hardening: keep SQL schema declarations in sync with tested RPC protections.
-- This migration is intended for a separately reviewed/apply step; branch-only until then.

CREATE OR REPLACE FUNCTION public.evu_admin_logout (
  t text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'pg_catalog'
  AS $function$
begin
  perform public.evu_assert(t);
  delete from public.evu_sessions where token = t;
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
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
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
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  -- Share the same transaction lock used by role changes.
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('evu-hq:director-count', 0));
  select * into t from hq_profiles where id = nullif(p->>'id','')::uuid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  if t.role = 'director' and (select count(*) from hq_profiles where role = 'director') < 2 then return hq_err('last_director','Нельзя удалить последнего директора.'); end if;
  delete from hq_profiles where id = t.id;
  perform hq_logw(me.name, 'profile_delete', t.name);
  return jsonb_build_object('ok', true);
end $function$;

-- Preserve the existing RPC grants. Function replacement does not reset ACLs.
