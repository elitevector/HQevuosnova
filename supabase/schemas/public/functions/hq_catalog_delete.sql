CREATE OR REPLACE FUNCTION public.hq_catalog_delete (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); tb text := p->>'table'; rid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  rid := nullif(p->>'id','')::uuid;
  if tb = 'ranks' then delete from hq_ranks where id = rid;
  elsif tb = 'medals' then delete from hq_medals where id = rid;
  elsif tb = 'punish' then delete from hq_punish_types where id = rid;
  elsif tb = 'avatars' then delete from hq_avatars where id = rid;
  else return hq_err('bad_request','Неизвестный справочник.'); end if;
  perform hq_logw(me.name, 'catalog_delete_' || tb, coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_catalog_delete"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_catalog_delete"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_catalog_delete"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_catalog_delete"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_catalog_delete"(jsonb) FROM PUBLIC, "anon";
