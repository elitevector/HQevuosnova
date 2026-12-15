CREATE OR REPLACE FUNCTION public.hq_catalog_save (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); tb text := p->>'table'; r jsonb := coalesce(p->'row', '{}'::jsonb); rid uuid; o uuid;
        nm text := left(btrim(coalesce(r->>'name','')), 80);
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  rid := nullif(r->>'id','')::uuid;
  if length(nm) < 1 then return hq_err('bad_request','Укажи название.'); end if;
  if r ? 'color' and not hq_ok_color(r->>'color') then return hq_err('bad_request','Цвет в формате #RRGGBB.'); end if;
  if r ? 'glyph' and not hq_ok_glyph(r->>'glyph') then return hq_err('bad_request','Неизвестный значок.'); end if;
  if r ? 'image_url' and coalesce(r->>'image_url','') <> '' and not public.hq_ok_image_url(r->>'image_url') then
    return hq_err('bad_request','Картинка должна находиться на сайте EVU HQ (PNG/JPEG/WEBP).');
  end if;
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
    if coalesce(r->>'kind','generated') = 'image' and not public.hq_ok_image_url(coalesce(r->>'image_url','')) then
      return hq_err('bad_request','Для аватарки-картинки нужна ссылка на PNG/JPEG/WEBP на сайте EVU HQ.');
    end if;
    if r ? 'bg' and not hq_ok_color(r->>'bg') then return hq_err('bad_request','Цвет фона в формате #RRGGBB.'); end if;
    if r ? 'fg' and not hq_ok_color(r->>'fg') then return hq_err('bad_request','Цвет значка в формате #RRGGBB.'); end if;
    if rid is null then insert into hq_avatars (name, kind, bg, fg, glyph, image_url, sort) values (nm, coalesce(r->>'kind','generated'), coalesce(nullif(r->>'bg',''), '#111111'), coalesce(nullif(r->>'fg',''), '#f0f0f0'), coalesce(nullif(r->>'glyph',''), 'logo'), coalesce(r->>'image_url',''), coalesce(nullif(r->>'sort','')::int, 0)) returning id into o;
    else update hq_avatars set name = nm, kind = coalesce(r->>'kind','generated'), bg = coalesce(nullif(r->>'bg',''), '#111111'), fg = coalesce(nullif(r->>'fg',''), '#f0f0f0'), glyph = coalesce(nullif(r->>'glyph',''), 'logo'), image_url = coalesce(r->>'image_url',''), sort = coalesce(nullif(r->>'sort','')::int, 0) where id = rid returning id into o; end if;
  else return hq_err('bad_request','Неизвестный справочник.'); end if;
  if o is null then return hq_err('not_found','Запись не найдена.'); end if;
  perform hq_logw(me.name, 'catalog_' || tb, nm, jsonb_build_object('id', o));
  return jsonb_build_object('ok', true, 'id', o);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_catalog_save"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_catalog_save"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_catalog_save"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_catalog_save"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_catalog_save"(jsonb) FROM PUBLIC, "anon";
