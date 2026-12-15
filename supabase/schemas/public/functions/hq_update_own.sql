CREATE OR REPLACE FUNCTION public.hq_update_own (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings; k text; d text; th text; aid uuid; tgt public.hq_profiles; fields jsonb := '[]'::jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  select * into st from hq_settings where id = 1;
  tgt := me;
  -- Офицеры и выше могут сбросить чужую аватарку только у нижестоящего участника.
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
      update hq_profiles set avatar_kind = 'none', avatar_id = null, avatar_data = '', avatar_thumb = '', updated_at = now() where id = tgt.id;
    elsif k = 'preset' then
      aid := nullif(p->>'avatar_id','')::uuid;
      if not exists (select 1 from hq_avatars where id = aid) then return hq_err('bad_avatar','Такой аватарки нет.'); end if;
      update hq_profiles set avatar_kind = 'preset', avatar_id = aid, avatar_data = '', avatar_thumb = '', updated_at = now() where id = tgt.id;
    elsif k = 'upload' then
      d := coalesce(p->>'avatar_data','');
      th := coalesce(nullif(p->>'avatar_thumb',''), case when d = tgt.avatar_data then tgt.avatar_thumb else '' end, '');
      if not coalesce(st.allow_upload, false) and me.role <> 'director' then return hq_err('forbidden','Загрузка аватарок отключена.'); end if;
      if d !~ '^data:image/jpeg;base64,[A-Za-z0-9+/]+={0,2}
        return hq_err('bad_avatar','Нужна картинка и JPEG-миниатюра допустимого размера.');
      end if;
      update hq_profiles set avatar_kind = 'upload', avatar_id = null, avatar_data = d, avatar_thumb = th, updated_at = now() where id = tgt.id;
    elsif k = 'url' then
      d := btrim(coalesce(p->>'avatar_data',''));
      if not coalesce(st.allow_url, false) and me.role <> 'director' then return hq_err('forbidden','Аватарки по ссылке отключены.'); end if;
      if not public.hq_ok_image_url(d) then return hq_err('bad_avatar','Картинка должна находиться на сайте EVU HQ (PNG/JPEG/WEBP).'); end if;
      update hq_profiles set avatar_kind = 'url', avatar_id = null, avatar_data = d, avatar_thumb = '', updated_at = now() where id = tgt.id;
    else return hq_err('bad_avatar','Неизвестный тип аватарки.'); end if;
  end if;
  if p ? 'bio' then fields := fields || jsonb_build_array('bio'); end if;
  if p ? 'avatar_kind' then fields := fields || jsonb_build_array('avatar_kind'); end if;
  if jsonb_array_length(fields) > 0 then
    perform hq_logw(
      me.name,
      case
        when tgt.id = me.id then 'profile_self_edit'
        when me.role = 'director' then 'profile_edit'
        else 'profile_avatar_reset'
      end,
      tgt.name,
      jsonb_build_object('fields', fields)
    );
  end if;
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "authenticated";
GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "service_role";
REVOKE ALL ON FUNCTION "public"."hq_update_own"(jsonb) FROM "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "postgres";
REVOKE ALL ON FUNCTION "public"."hq_update_own"(jsonb) FROM PUBLIC, "anon"; or length(d) > 40000
         or th !~ '^data:image/jpeg;base64,[A-Za-z0-9+/]+={0,2}
        return hq_err('bad_avatar','Нужна картинка и JPEG-миниатюра допустимого размера.');
      end if;
      update hq_profiles set avatar_kind = 'upload', avatar_id = null, avatar_data = d, avatar_thumb = th, updated_at = now() where id = tgt.id;
    elsif k = 'url' then
      d := btrim(coalesce(p->>'avatar_data',''));
      if not coalesce(st.allow_url, false) and me.role <> 'director' then return hq_err('forbidden','Аватарки по ссылке отключены.'); end if;
      if not public.hq_ok_image_url(d) then return hq_err('bad_avatar','Картинка должна находиться на сайте EVU HQ (PNG/JPEG/WEBP).'); end if;
      update hq_profiles set avatar_kind = 'url', avatar_id = null, avatar_data = d, avatar_thumb = '', updated_at = now() where id = tgt.id;
    else return hq_err('bad_avatar','Неизвестный тип аватарки.'); end if;
  end if;
  if p ? 'bio' then fields := fields || jsonb_build_array('bio'); end if;
  if p ? 'avatar_kind' then fields := fields || jsonb_build_array('avatar_kind'); end if;
  if jsonb_array_length(fields) > 0 then
    perform hq_logw(
      me.name,
      case
        when tgt.id = me.id then 'profile_self_edit'
        when me.role = 'director' then 'profile_edit'
        else 'profile_avatar_reset'
      end,
      tgt.name,
      jsonb_build_object('fields', fields)
    );
  end if;
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "authenticated";
GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "service_role";
REVOKE ALL ON FUNCTION "public"."hq_update_own"(jsonb) FROM "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "postgres";
REVOKE ALL ON FUNCTION "public"."hq_update_own"(jsonb) FROM PUBLIC, "anon"; or length(th) > 4000 then
        return hq_err('bad_avatar','Нужна картинка и JPEG-миниатюра допустимого размера.');
      end if;
      update hq_profiles set avatar_kind = 'upload', avatar_id = null, avatar_data = d, avatar_thumb = th, updated_at = now() where id = tgt.id;
    elsif k = 'url' then
      d := btrim(coalesce(p->>'avatar_data',''));
      if not coalesce(st.allow_url, false) and me.role <> 'director' then return hq_err('forbidden','Аватарки по ссылке отключены.'); end if;
      if not public.hq_ok_image_url(d) then return hq_err('bad_avatar','Картинка должна находиться на сайте EVU HQ (PNG/JPEG/WEBP).'); end if;
      update hq_profiles set avatar_kind = 'url', avatar_id = null, avatar_data = d, avatar_thumb = '', updated_at = now() where id = tgt.id;
    else return hq_err('bad_avatar','Неизвестный тип аватарки.'); end if;
  end if;
  if p ? 'bio' then fields := fields || jsonb_build_array('bio'); end if;
  if p ? 'avatar_kind' then fields := fields || jsonb_build_array('avatar_kind'); end if;
  if jsonb_array_length(fields) > 0 then
    perform hq_logw(
      me.name,
      case
        when tgt.id = me.id then 'profile_self_edit'
        when me.role = 'director' then 'profile_edit'
        else 'profile_avatar_reset'
      end,
      tgt.name,
      jsonb_build_object('fields', fields)
    );
  end if;
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "authenticated";
GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "service_role";
REVOKE ALL ON FUNCTION "public"."hq_update_own"(jsonb) FROM "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_update_own"(jsonb) TO "postgres";
REVOKE ALL ON FUNCTION "public"."hq_update_own"(jsonb) FROM PUBLIC, "anon";