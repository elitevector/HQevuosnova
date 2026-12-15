CREATE OR REPLACE FUNCTION public.hq_init (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); st public.hq_settings;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('read', 120, p);
  if g is not null then return g; end if;
  select * into st from hq_settings where id = 1;
  return jsonb_build_object('ok', true,
    'me', case when me.id is null then null else jsonb_build_object(
      'id', me.id, 'discord_id', me.discord_id, 'discord_name', me.discord_name,
      'name', me.name, 'roblox', me.roblox, 'role', me.role, 'unit', me.unit,
      'rank_id', me.rank_id, 'status', me.status, 'avatar_kind', me.avatar_kind,
      'avatar_id', me.avatar_id, 'avatar_data', me.avatar_data, 'avatar_thumb', me.avatar_thumb,
      'bio', me.bio, 'joined_at', me.joined_at, 'created_at', me.created_at, 'updated_at', me.updated_at
    ) end,
    'settings', jsonb_build_object(
      'allow_upload', st.allow_upload,
      'allow_url', st.allow_url,
      'roster_for_members', st.roster_for_members
    ),
    'ranks', coalesce((select jsonb_agg(jsonb_build_object(
      'id', r.id, 'unit', r.unit, 'name', r.name, 'short', r.short, 'sort', r.sort, 'color', r.color
    ) order by r.unit, r.sort) from (select * from hq_ranks order by unit, sort limit 500) r), '[]'),
    'medals', coalesce((select jsonb_agg(jsonb_build_object(
      'id', m.id, 'name', m.name, 'description', m.description, 'glyph', m.glyph,
      'color', m.color, 'image_url', m.image_url, 'tier', m.tier, 'sort', m.sort
    ) order by m.sort, m.name) from (select * from hq_medals order by sort, name limit 500) m), '[]'),
    'punish', coalesce((select jsonb_agg(jsonb_build_object(
      'id', x.id, 'name', x.name, 'description', x.description, 'severity', x.severity,
      'days', x.days, 'color', x.color, 'sort', x.sort
    ) order by x.sort, x.name) from (select * from hq_punish_types order by sort, name limit 500) x), '[]'),
    'avatars', coalesce((select jsonb_agg(jsonb_build_object(
      'id', a.id, 'name', a.name, 'kind', a.kind, 'bg', a.bg, 'fg', a.fg,
      'glyph', a.glyph, 'image_url', a.image_url, 'sort', a.sort
    ) order by a.sort, a.name) from (select * from hq_avatars order by sort, name limit 500) a), '[]'));
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_init"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_init"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_init"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_init"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_init"(jsonb) FROM PUBLIC, "anon";
