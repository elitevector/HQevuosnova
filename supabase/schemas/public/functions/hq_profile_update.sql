CREATE OR REPLACE FUNCTION public.hq_profile_update (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; pt jsonb := coalesce(p->'patch', '{}'::jsonb); nr text; nk text; ka text; th text;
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
    if ka = 'upload' and (
      coalesce(pt->>'avatar_data','') !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}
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
    avatar_thumb = case when pt ? 'avatar_kind' then (case when pt->>'avatar_kind' = 'upload' then pt->>'avatar_thumb' else '' end) else avatar_thumb end,
    updated_at = now()
  where id = t.id;
  perform hq_logw(me.name, 'profile_edit', t.name, jsonb_build_object('fields', (select jsonb_agg(k) from jsonb_object_keys(pt) k)));
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_profile_update"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_profile_update"(jsonb) FROM PUBLIC, "anon";

      or length(coalesce(pt->>'avatar_data','')) > 40000
      or coalesce(pt->>'avatar_thumb','') !~ '^data:image/jpeg;base64,[A-Za-z0-9+/]+={0,2}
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

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_profile_update"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_profile_update"(jsonb) FROM PUBLIC, "anon";

      or length(coalesce(pt->>'avatar_thumb','')) > 4000
    ) then return hq_err('bad_avatar','Нужна картинка и JPEG-миниатюра допустимого размера.'); end if;
    if ka = 'url' and not public.hq_ok_image_url(coalesce(pt->>'avatar_data','')) then
      return hq_err('bad_avatar','Картинка должна находиться на сайте EVU HQ (PNG/JPEG/WEBP).');
    end if;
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

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_profile_update"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_profile_update"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_profile_update"(jsonb) FROM PUBLIC, "anon";
