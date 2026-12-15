-- Store EVU invitation codes as SHA-256 digests instead of recoverable plaintext.
-- The plaintext code is returned to the director only during creation.
-- The existing live rows have zero redeemable codes at migration time.

ALTER TABLE public.hq_codes RENAME COLUMN code_norm TO code_hash;
ALTER TABLE public.hq_codes RENAME CONSTRAINT hq_codes_code_norm_key TO hq_codes_code_hash_key;

UPDATE public.hq_codes
SET
  code = 'EVU-****-****-' || right(code_hash, 4),
  code_hash = encode(extensions.digest(code_hash, 'sha256'), 'hex')
WHERE code_hash !~ '^[a-f0-9]{64}$';

-- Older successful claims logged the full code as a free-text target.
UPDATE public.hq_log
SET target = 'EVU invitation code [redacted]'
WHERE action = 'claim' AND target LIKE 'EVU-%';

-- EVU HQ security hardening.
-- This migration updates the live database only when explicitly applied.

-- Use the Supabase-managed Discord identity, never user-editable user_metadata.

-- Keep public wrappers unchanged: they continue to call hq_guard before these
-- internal implementations. Never replace the public RPC wrappers with bodies.
-- EVU HQ security hardening.
-- This migration updates the live database only when explicitly applied.

-- Use the Supabase-managed Discord identity, never user-editable user_metadata.
CREATE OR REPLACE FUNCTION public.hq_claim_impl (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare cn text; c public.hq_codes; nm text; rb text; pid uuid; mid uuid; m public.hq_medals; pt public.hq_punish_types; dn text; did text; uid uuid := auth.uid();
begin
  if uid is null then return hq_err('unauthorized','Требуется вход через Discord.'); end if;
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
  if coalesce(did, '') !~ '^[0-9]{17,20}$' then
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


CREATE OR REPLACE FUNCTION public.hq_code_create_impl (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); n int; i int; c text; rk uuid;
        rl text := coalesce(nullif(p->>'role',''), 'cadet'); un text := left(btrim(coalesce(p->>'unit','')), 40); nrn text := left(btrim(coalesce(p->>'new_rank_name','')), 60);
        meds uuid[]; ex timestamptz; mx int; out jsonb := '[]'::jsonb; pid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  n := least(20, greatest(1, coalesce(nullif(p->>'count','')::int, 1)));
  mx := least(1000, greatest(1, coalesce(nullif(p->>'max_uses','')::int, 1)));
  rk := nullif(p->>'rank_id','')::uuid;
  pid := nullif(p->>'punish_id','')::uuid;
  if rl not in ('cadet','soldier','officer','commander','director','admin') then return hq_err('bad_request','Неизвестная роль.'); end if;
  if rl in ('officer','commander','director','admin') and mx > 1 then
    return hq_err('privileged_code_single_use','Коды для повышенных ролей могут использоваться только один раз.');
  end if;
  if nrn <> '' then
    insert into hq_ranks (unit, name, sort) values (un, nrn, coalesce((select max(sort) from hq_ranks where unit = un), 0) + 1) returning id into rk;
  end if;
  if rk is not null and not exists (select 1 from hq_ranks where id = rk) then rk := null; end if;
  select coalesce(array_agg(m.id), '{}') into meds from hq_medals m where m.id::text in (select jsonb_array_elements_text(coalesce(p->'medal_ids', '[]'::jsonb)));
  if pid is not null and not exists (select 1 from hq_punish_types where id = pid) then pid := null; end if;
  ex := case when nullif(p->>'expires_days','') is null then null else now() + make_interval(days => least(365, greatest(1, (p->>'expires_days')::int))) end;
  for i in 1..n loop
    c := hq_gen_code();
    insert into hq_codes (code, code_hash, role, unit, rank_id, name_hint, lock_name, roblox_hint, avatar_id, medal_ids, punish_id, punish_text, start_note, label, expires_at, max_uses, created_by_name)
    values ('EVU-****-****-' || right(replace(c, '-', ''), 4),
            encode(extensions.digest(replace(c, '-', ''), 'sha256'), 'hex'),
            rl, un, rk, left(btrim(coalesce(p->>'name_hint','')), 40), coalesce((p->>'lock_name')::boolean, false), left(btrim(coalesce(p->>'roblox_hint','')), 40),
            (select id from hq_avatars where id = nullif(p->>'avatar_id','')::uuid), meds, pid, left(coalesce(p->>'punish_text',''), 1000),
            left(coalesce(p->>'start_note',''), 1000), left(coalesce(p->>'label',''), 80), ex, mx, me.name);
    out := out || to_jsonb(c);
  end loop;
  perform hq_logw(me.name, 'code_create', rl, jsonb_build_object('count', n));
  return jsonb_build_object('ok', true, 'codes', out);
end $function$;


CREATE OR REPLACE FUNCTION public.hq_code_list_impl (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); items jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  -- Do not return invitation secrets (raw code or hash) to the browser after creation.
  select coalesce(jsonb_agg(jsonb_build_object(
    'id', c.id, 'role', c.role, 'unit', c.unit, 'rank_id', c.rank_id,
    'name_hint', c.name_hint, 'label', c.label, 'uses', c.uses,
    'max_uses', c.max_uses, 'revoked', c.revoked,
    'expires_at', c.expires_at, 'created_at', c.created_at
  ) order by c.created_at desc), '[]'::jsonb)
  into items
  from (select * from hq_codes order by created_at desc limit 500) c;
  perform hq_logw(me.name, 'code_list', '', jsonb_build_object('count', jsonb_array_length(items)));
  return jsonb_build_object('ok', true, 'items', items);
end $function$;


CREATE OR REPLACE FUNCTION public.hq_gen_code()
  RETURNS text
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare alpha text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; b bytea; s text := ''; i int; c text;
begin
  loop
    b := gen_random_bytes(12); s := '';
    for i in 0..11 loop s := s || substr(alpha, (get_byte(b, i) % 32) + 1, 1); end loop;
    c := 'EVU-' || substr(s,1,4) || '-' || substr(s,5,4) || '-' || substr(s,9,4);
    exit when not exists (select 1 from hq_codes where code_hash = encode(extensions.digest(replace(c, '-', ''), 'sha256'), 'hex'));
  end loop;
  return c;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_gen_code"() TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_gen_code"() FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_gen_code"() TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_gen_code"() FROM PUBLIC, "anon", "authenticated";


CREATE OR REPLACE FUNCTION public.hq_bootstrap()
  RETURNS text
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare c text;
begin
  if exists (select 1 from hq_profiles where role = 'director') then return 'Директор уже создан, новый код не нужен.'; end if;
  -- A hashed invite cannot be recovered. Revoke any previous unclaimed bootstrap
  -- invites and issue a fresh one-time code to the authorized service caller.
  update hq_codes set revoked = true
  where role = 'director' and not revoked and uses < max_uses
    and (expires_at is null or expires_at > now());
  c := hq_gen_code();
  insert into hq_codes (code, code_hash, role, label, expires_at, created_by_name)
  values ('EVU-****-****-' || right(replace(c, '-', ''), 4),
          encode(extensions.digest(replace(c, '-', ''), 'sha256'), 'hex'),
          'director', 'Первый директор', now() + interval '7 days', 'SQL');
  return c;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_bootstrap"() TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_bootstrap"() FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_bootstrap"() TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_bootstrap"() FROM PUBLIC, "anon", "authenticated";



REVOKE ALL ON FUNCTION public.hq_claim_impl(jsonb) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.hq_claim_impl(jsonb) TO postgres;
REVOKE ALL ON FUNCTION public.hq_code_create_impl(jsonb) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.hq_code_create_impl(jsonb) TO postgres;
REVOKE ALL ON FUNCTION public.hq_code_list_impl(jsonb) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.hq_code_list_impl(jsonb) TO postgres;
