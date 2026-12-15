CREATE OR REPLACE FUNCTION public.hq_init (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  select * into st from hq_settings where id = 1;
  return jsonb_build_object('ok', true,
    'me', case when me.id is null then null else jsonb_build_object(
      'id', me.id, 'discord_id', me.discord_id, 'discord_name', me.discord_name,
      'name', me.name, 'roblox', me.roblox, 'role', me.role, 'unit', me.unit,
      'rank_id', me.rank_id, 'status', me.status, 'avatar_kind', me.avatar_kind,
      'avatar_id', me.avatar_id, 'avatar_data', me.avatar_data, 'avatar_thumb', me.avatar_thumb,
      'bio', me.bio, 'joined_at', me.joined_at, 'created_at', me.created_at, 'updated_at', me.updated_at
    ) end,
    'settings', to_jsonb(st) - 'id',
    'ranks', coalesce((select jsonb_agg(to_jsonb(r) order by r.unit, r.sort) from (select * from hq_ranks order by unit, sort limit 500) r), '[]'),
    'medals', coalesce((select jsonb_agg(to_jsonb(m) order by m.sort, m.name) from (select * from hq_medals order by sort, name limit 500) m), '[]'),
    'punish', coalesce((select jsonb_agg(to_jsonb(x) order by x.sort, x.name) from (select * from hq_punish_types order by sort, name limit 500) x), '[]'),
    'avatars', coalesce((select jsonb_agg(to_jsonb(a) order by a.sort, a.name) from (select * from hq_avatars order by sort, name limit 500) a), '[]'));
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_init"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_init"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_init"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_init"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_init"(jsonb) FROM PUBLIC, "anon";
