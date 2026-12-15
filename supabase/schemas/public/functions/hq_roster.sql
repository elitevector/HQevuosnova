CREATE OR REPLACE FUNCTION public.hq_roster (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); st public.hq_settings; staff boolean;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('read', 120, p);
  if g is not null then return g; end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  select * into st from hq_settings where id = 1;
  staff := hq_level(me.role) >= 3 or me.role = 'admin';
  if not coalesce(st.roster_for_members, false) and not staff then return hq_err('forbidden','Состав скрыт настройками.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object('id', x.id, 'name', x.name, 'roblox', x.roblox, 'role', x.role, 'unit', x.unit,
        'status', x.status, 'rank_id', x.rank_id, 'avatar_kind', x.avatar_kind, 'avatar_id', x.avatar_id,
        'avatar_data', case when x.avatar_kind = 'upload' then coalesce(nullif(x.avatar_thumb,''),'')
                            when x.avatar_kind = 'url' then x.avatar_data else '' end,
        'medals', (select count(*) from hq_events e where e.profile_id = x.id and e.kind = 'medal' and not e.revoked),
        'punish', case when staff then (select count(*) from hq_events e where e.profile_id = x.id and e.kind = 'punishment' and not e.revoked
                     and (e.expires_at is null or e.expires_at > now())) else null end)
      order by hq_level(x.role) desc, (select sort from hq_ranks r where r.id = x.rank_id) desc nulls last, x.name)
    from (
      select x.* from hq_profiles x
      where x.role <> 'admin' or (me.role = 'director' and coalesce((p->>'all')::boolean, false))
      order by hq_level(x.role) desc, (select sort from hq_ranks r where r.id = x.rank_id) desc nulls last, x.name
      limit 1000
    ) x), '[]'),
    'truncated', (select count(*) > 1000 from hq_profiles x
      where x.role <> 'admin' or (me.role = 'director' and coalesce((p->>'all')::boolean, false))));
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_roster"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_roster"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_roster"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_roster"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_roster"(jsonb) FROM PUBLIC, "anon";
