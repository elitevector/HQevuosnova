-- EVU HQ security hardening.
-- This migration updates the live database only when explicitly applied.

-- Use the Supabase-managed Discord identity, never user-editable user_metadata.
CREATE OR REPLACE FUNCTION public.hq_claim (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; cn text; c public.hq_codes; nm text; rb text; pid uuid; mid uuid; m public.hq_medals; pt public.hq_punish_types; dn text; did text; uid uuid := auth.uid();
begin
  if uid is null then return hq_err('unauthorized','Требуется вход через Discord.'); end if;
  g := public.hq_guard('claim', 20, p);
  if g is not null then return g; end if;
  -- Serialize claims per authenticated user to prevent parallel attempts bypassing the limit or double-claiming.
  perform pg_advisory_xact_lock(hashtextextended(uid::text, 0));
  -- Keep the attempt table bounded without deleting recent lockout evidence.
  delete from hq_attempts
  where id in (
    select id from hq_attempts
    where at < now() - interval '24 hours'
    order by at
    limit 500
  );
  if exists (select 1 from hq_profiles where user_id = uid) then return hq_err('has_profile','У тебя уже есть личное дело.'); end if;
  if (select count(*) from hq_attempts where user_id = uid and not ok and at > now() - interval '15 minutes') >= 5 then
    return hq_err('locked','Слишком много неверных кодов. Подожди 15 минут.');
  end if;
  -- Codes are stored as SHA-256 digests; reject malformed input before hashing.
  if length(coalesce(p->>'code','')) > 40 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('bad_code','Код недействителен, истёк или уже использован.');
  end if;
  cn := upper(regexp_replace(coalesce(p->>'code',''), '[^A-Za-z0-9]', '', 'g'));
  if length(cn) <> 15 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('bad_code','Код недействителен, истёк или уже использован.');
  end if;
  select * into c
  from hq_codes
  where code_hash = encode(extensions.digest(cn, 'sha256'), 'hex')
  for update;
  if c.id is null or c.revoked or c.uses >= c.max_uses or (c.expires_at is not null and c.expires_at <= now()) then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('bad_code','Код недействителен, истёк или уже использован.');
  end if;
  nm := left(btrim(coalesce(nullif(case when c.lock_name then c.name_hint end, ''), p->>'name', c.name_hint, '')), 40);
  rb := left(btrim(coalesce(nullif(c.roblox_hint, ''), p->>'roblox', '')), 40);
  if length(nm) < 2 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('bad_name','Укажи имя или позывной (от 2 символов).');
  end if;
  if c.role <> 'admin' and length(rb) < 3 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('bad_roblox','Укажи ник в Roblox (от 3 символов).');
  end if;
  dn := left(coalesce(auth.jwt()->'user_metadata'->'custom_claims'->>'global_name', auth.jwt()->'user_metadata'->>'full_name', auth.jwt()->'user_metadata'->>'name', ''), 80);
  -- user_metadata is user-editable; use the provider identity stored by Supabase Auth.
  select left(i.provider_id, 25) into did
  from auth.identities i
  where i.user_id = uid and i.provider = 'discord'
  order by i.created_at desc
  limit 1;
  if coalesce(did, '') !~ '^[0-9]{17,20}
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
 then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('discord_identity_missing','Не удалось подтвердить Discord ID. Повтори вход через Discord.');
  end if;

  insert into hq_profiles (user_id, discord_id, discord_name, name, roblox, role, unit, rank_id, avatar_kind, avatar_id, code_id)
  values (uid, did, dn, nm, rb, c.role, case when c.role = 'admin' then '' else c.unit end,
          case when c.role = 'admin' then null else c.rank_id end,
          case when c.avatar_id is null then 'none' else 'preset' end, c.avatar_id, c.id)
  returning id into pid;

  insert into hq_events (profile_id, kind, title, body, issued_by_name)
  values (pid, 'join', 'Вступление в штаб', coalesce((select 'Звание: ' || r.name from hq_ranks r where r.id = c.rank_id), ''), 'Код доступа');
  if c.role <> 'admin' then
    foreach mid in array c.medal_ids loop
      select * into m from hq_medals where id = mid;
      if m.id is not null then
        insert into hq_events (profile_id, kind, title, body, medal_id, issued_by_name) values (pid, 'medal', m.name, 'Выдана при вступлении.', m.id, 'Код доступа');
      end if;
    end loop;
    if c.punish_id is not null then
      select * into pt from hq_punish_types where id = c.punish_id;
      if pt.id is not null then
        insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by_name)
        values (pid, 'punishment', pt.name, c.punish_text, pt.id, pt.severity, case when pt.days is null then null else now() + make_interval(days => pt.days) end, 'Код доступа');
      end if;
    end if;
    if c.start_note <> '' then
      insert into hq_events (profile_id, kind, title, body, issued_by_name) values (pid, 'note', 'Запись при вступлении', c.start_note, 'Код доступа');
    end if;
  end if;
  update hq_codes set uses = uses + 1, last_used_at = now() where id = c.id;
  insert into hq_attempts(user_id, ok) values (uid, true);
  perform hq_logw(nm, 'claim', c.code, jsonb_build_object('profile', pid, 'role', c.role));
  return jsonb_build_object('ok', true, 'profile_id', pid);
end $function$;

GRANT EXECUTE ON FUNCTION public.hq_claim(jsonb) TO authenticated, service_role;
REVOKE ALL ON FUNCTION public.hq_claim(jsonb) FROM PUBLIC, anon;
