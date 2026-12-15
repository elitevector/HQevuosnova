-- Keep the public hq_profile_get wrapper intact: it performs authentication,
-- rate limiting, and safe error handling before calling this private implementation.
-- Harden the input validator and shared limiter, then replace only the implementation.
CREATE OR REPLACE FUNCTION public.hq_bad_input (
  o jsonb,
  d integer DEFAULT 0
)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  k text;
  v jsonb;
  t text;
  s text;
  uu text := '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
BEGIN
  IF o IS NULL THEN RETURN false; END IF;
  IF jsonb_typeof(o) <> 'object' THEN RETURN true; END IF;
  FOR k, v IN SELECT key, value FROM jsonb_each(o) LOOP
    t := jsonb_typeof(v);
    IF t = 'null' THEN CONTINUE; END IF;
    s := v #>> '{}';
    IF k = 'id' OR k ~ '_id$' THEN
      IF t <> 'string' OR (s <> '' AND s !~* uu) THEN RETURN true; END IF;
    ELSIF k = 'medal_ids' THEN
      IF t <> 'array' THEN RETURN true; END IF;
      IF EXISTS (
        SELECT 1 FROM jsonb_array_elements_text(v) x WHERE x !~* uu
      ) THEN RETURN true; END IF;
    ELSIF k IN ('count','days','sort','severity','tier','limit','max_uses','expires_days') THEN
      IF t NOT IN ('number','string') OR (s <> '' AND s !~ '^-?[0-9]{1,9}$') THEN RETURN true; END IF;
    ELSIF k IN ('joined_at','issued_at','expires_at') THEN
      IF t <> 'string' OR (s <> '' AND s !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9:.+Z-]{1,30})?$') THEN RETURN true; END IF;
    ELSIF k IN ('lock_name','revoke','delete','all','reset','visible','revoked','allow_upload','allow_url','roster_for_members') THEN
      IF t <> 'boolean' AND NOT (t = 'string' AND s IN ('true','false')) THEN RETURN true; END IF;
    ELSIF k IN ('row','patch','event') THEN
      IF t <> 'object' OR d >= 1 THEN RETURN true; END IF;
      IF public.hq_bad_input(v, d + 1) THEN RETURN true; END IF;
    END IF;
  END LOOP;
  RETURN false;
END
$function$;

GRANT EXECUTE ON FUNCTION "public"."hq_bad_input"(jsonb, integer) TO "service_role";
REVOKE ALL ON FUNCTION "public"."hq_bad_input"(jsonb, integer) FROM "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_bad_input"(jsonb, integer) TO "postgres";
REVOKE ALL ON FUNCTION "public"."hq_bad_input"(jsonb, integer) FROM PUBLIC, "anon", "authenticated";

CREATE OR REPLACE FUNCTION public.hq_guard (
  b_name text,
  lim integer,
  p jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  w timestamptz := to_timestamp(floor(extract(epoch from now()) / 60) * 60);
  c integer;
BEGIN
  IF b_name IS NULL OR b_name NOT IN ('read','write','claim') OR lim IS NULL OR lim < 1 OR lim > 120 THEN
    RETURN public.hq_err('bad_request','Некорректная операция.');
  END IF;
  IF p IS NOT NULL AND octet_length(p::text) > 120000 THEN
    RETURN public.hq_err('too_large','Слишком большой запрос.');
  END IF;
  INSERT INTO public.hq_rl (user_id, bucket, win, n)
  VALUES (auth.uid(), b_name, w, 1)
  ON CONFLICT (user_id, bucket, win)
  DO UPDATE SET n = public.hq_rl.n + 1
  RETURNING n INTO c;
  IF random() < 0.02 THEN
    DELETE FROM public.hq_rl WHERE win < now() - interval '2 hours';
  END IF;
  IF c > lim THEN
    RETURN public.hq_err('rate_limited','Слишком много запросов. Подожди минуту и повтори.');
  END IF;
  IF public.hq_bad_input(p) THEN
    RETURN public.hq_err('bad_request','Некорректные данные запроса.');
  END IF;
  RETURN NULL;
END
$function$;

REVOKE ALL ON FUNCTION "public"."hq_guard"(text, integer, jsonb)
  FROM PUBLIC, "anon", "authenticated", "service_role";
GRANT EXECUTE ON FUNCTION "public"."hq_guard"(text, integer, jsonb) TO "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_guard"(text, integer, jsonb) TO "service_role";

CREATE OR REPLACE FUNCTION public.hq_profile_get_impl (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; selfv boolean; staff boolean; dir boolean;
        prof jsonb; ev jsonb; vi jsonb; tid uuid; roster_visible boolean;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  begin tid := coalesce(nullif(p->>'id','')::uuid, me.id); exception when others then return hq_err('bad_request','Некорректный id.'); end;
  select * into t from hq_profiles where id = tid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  selfv := t.id = me.id; dir := me.role = 'director'; staff := hq_level(me.role) >= 3;
  if t.role = 'admin' and not (selfv or dir) then return hq_err('not_found','Личное дело не найдено.'); end if;

  -- Match hq_roster access: hiding the roster must also hide direct UUID lookups.
  -- Preserve self access and the existing elevated staff/admin access model.
  if not selfv and not staff and me.role <> 'admin' then
    select coalesce(s.roster_for_members, false) into roster_visible
    from hq_settings s where s.id = 1;
    if not coalesce(roster_visible, false) then
      return hq_err('not_found','Личное дело не найдено.');
    end if;
  end if;

  -- Explicit response allowlist prevents future profile columns from leaking
  -- automatically through to_jsonb(t).
  prof := jsonb_build_object(
    'id', t.id,
    'discord_id', t.discord_id,
    'discord_name', t.discord_name,
    'name', t.name,
    'roblox', t.roblox,
    'role', t.role,
    'unit', t.unit,
    'rank_id', t.rank_id,
    'status', t.status,
    'avatar_kind', t.avatar_kind,
    'avatar_id', t.avatar_id,
    'avatar_data', case
      when selfv or dir then t.avatar_data
      when t.avatar_kind = 'upload' then coalesce(nullif(t.avatar_thumb,''),'')
      else t.avatar_data
    end,
    'avatar_thumb', t.avatar_thumb,
    'bio', t.bio,
    'staff_notes', t.staff_notes,
    'joined_at', t.joined_at,
    'created_at', t.created_at,
    'updated_at', t.updated_at
  );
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
    from (
      select e.* from hq_events e
      where e.profile_id = t.id
        and (dir
             or (selfv and e.kind <> 'staff_note')
             or (staff and not selfv)
             or (not selfv and not staff and e.kind in ('join','promotion','demotion','medal','note') and not e.revoked))
      order by e.issued_at desc
      limit 500
    ) e;
  end if;

  -- A member may view only violations explicitly linked to their profile.
  -- Roblox names supplied during claim are not proof of account ownership.
  if selfv then
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', v.id, 'roblox', v.roblox, 'profile_id', v.profile_id,
      'rule', v.rule, 'description', v.description, 'severity', v.severity,
      'status', v.status, 'evidence_url', v.evidence_url,
      'created_by_name', v.created_by_name, 'created_at', v.created_at,
      'resolved_at', v.resolved_at, 'resolved_by_name', v.resolved_by_name
    ) order by v.created_at desc), '[]'::jsonb) into vi
    from (select v.* from hq_violations v where v.profile_id = t.id order by v.created_at desc limit 500) v;
  elsif me.role in ('admin','director') then
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', v.id, 'roblox', v.roblox, 'profile_id', v.profile_id,
      'rule', v.rule, 'description', v.description, 'severity', v.severity,
      'status', v.status, 'evidence_url', v.evidence_url,
      'created_by_name', v.created_by_name, 'created_at', v.created_at,
      'resolved_at', v.resolved_at, 'resolved_by_name', v.resolved_by_name
    ) order by v.created_at desc), '[]'::jsonb) into vi
    from (
      select v.* from hq_violations v
      where v.profile_id = t.id or (t.roblox <> '' and lower(v.roblox) = lower(t.roblox))
      order by v.created_at desc
      limit 500
    ) v;
  else
    vi := '[]'::jsonb;
  end if;

  return jsonb_build_object('ok', true, 'profile', prof, 'events', ev, 'violations', vi,
    'can', jsonb_build_object(
      'issue', staff and t.role <> 'admin' and (dir or hq_level(t.role) < hq_level(me.role)),
      'promote', hq_level(me.role) >= 4 and t.role <> 'admin' and (dir or hq_level(t.role) < hq_level(me.role)),
      'self', selfv));
end $function$;

REVOKE ALL ON FUNCTION "public"."hq_profile_get_impl"(jsonb)
  FROM PUBLIC, "anon", "authenticated", "service_role";
GRANT EXECUTE ON FUNCTION "public"."hq_profile_get_impl"(jsonb) TO "postgres";

-- Pin immutable helper functions to pg_catalog to remove mutable search_path warnings.
ALTER FUNCTION public.hq_ok_glyph(text) SET search_path = pg_catalog;
ALTER FUNCTION public.hq_level(text) SET search_path = pg_catalog;
ALTER FUNCTION public.hq_err(text, text) SET search_path = pg_catalog;
ALTER FUNCTION public.hq_ok_color(text) SET search_path = pg_catalog;

-- Cover all currently unindexed HQ foreign keys reported by the database advisor.
CREATE INDEX IF NOT EXISTS hq_codes_avatar_id_idx ON public.hq_codes (avatar_id);
CREATE INDEX IF NOT EXISTS hq_codes_punish_id_idx ON public.hq_codes (punish_id);
CREATE INDEX IF NOT EXISTS hq_codes_rank_id_idx ON public.hq_codes (rank_id);
CREATE INDEX IF NOT EXISTS hq_events_medal_id_idx ON public.hq_events (medal_id);
CREATE INDEX IF NOT EXISTS hq_events_punish_id_idx ON public.hq_events (punish_id);
CREATE INDEX IF NOT EXISTS hq_profiles_avatar_id_idx ON public.hq_profiles (avatar_id);
CREATE INDEX IF NOT EXISTS hq_profiles_rank_id_idx ON public.hq_profiles (rank_id);
CREATE INDEX IF NOT EXISTS hq_violations_profile_id_idx ON public.hq_violations (profile_id);
