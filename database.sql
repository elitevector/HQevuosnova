-- =====================================================================
-- EVU: ВСЯ БАЗА ДАННЫХ В ОДНОМ ФАЙЛЕ (проект Supabase, SQL Editor)
-- Часть 1: заявки, админы, настройки набора.
-- Часть 2: тексты и карточки сайтов (набор, академия, штаб) и пароль редактора.
-- Часть 3: штаб (HQ): личные дела, роли, звания, медали, наказания, нарушения, коды доступа.
-- Весь файл можно запускать целиком и повторно: ничего не сломается.
-- ПОСЛЕ запуска выполни отдельно две строки из блока «ПОСЛЕ ЗАПУСКА» внизу.
-- =====================================================================

-- ################ ЧАСТЬ 1: ЗАЯВКИ ################
-- EVU Recruitment: схема БД. Выполнить целиком в Supabase → SQL Editor.
create extension if not exists pgcrypto;

-- Публичные (несекретные) настройки рекрутинга. Единственная строка id = 1.
create table if not exists public.settings (
  id int primary key default 1 check (id = 1),
  recruitment_open boolean not null default false,
  closed_message text not null default 'Набор в EVU временно закрыт. Подача заявок недоступна.',
  success_message text not null default 'Ваша заявка принята и передана на рассмотрение. Ожидайте решения администрации.',
  rules_text text not null default E'Требования к кандидатам определяются руководством EVU.\nЗаявка заполняется полностью и честно.\nДля подачи нужен аккаунт Discord.\nПовторная подача возможна через 14 дней после отправки.',
  min_age int not null default 0 check (min_age between 0 and 99),
  notify_new boolean not null default true,
  notify_accepted boolean not null default true,
  notify_rejected boolean not null default true,
  notify_toggle boolean not null default true,
  notify_error boolean not null default true,
  updated_at timestamptz not null default now(),
  updated_by text
);
insert into public.settings (id) values (1) on conflict do nothing;

create table if not exists public.applications (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  discord_id text not null,
  discord_name text not null,
  roblox text not null,
  answers jsonb not null,
  status text not null default 'new' check (status in ('new','review','accepted','rejected','info')),
  notes jsonb not null default '[]'::jsonb,
  role_status text not null default 'none' check (role_status in ('none','granted','failed','pending')),
  role_error text not null default '',
  reviewed_by text,
  reviewed_at timestamptz,
  source text not null default 'web'
);
create index if not exists applications_created_idx on public.applications (created_at desc);
create index if not exists applications_discord_idx on public.applications (discord_id);

create table if not exists public.admins (
  discord_id text primary key,
  name text,
  role text not null check (role in ('viewer','reviewer','owner')),
  created_at timestamptz not null default now()
);

create table if not exists public.admin_log (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  admin_discord_id text,
  admin_name text,
  application_id uuid,
  action text not null,
  details jsonb not null default '{}'::jsonb
);
create index if not exists admin_log_created_idx on public.admin_log (created_at desc);
create index if not exists admin_log_app_idx on public.admin_log (application_id);

-- Состояние 14-дневного ограничения. Хранится на сервере по Discord ID
-- и НЕ зависит от удаления заявки администратором.
create table if not exists public.submission_locks (
  discord_id text primary key,
  locked_until timestamptz not null,
  last_application uuid
);

-- Атомарная попытка занять слот подачи: возвращает locked_until или NULL, если ещё действует блокировка.
create or replace function public.try_lock(p_discord text, p_days int)
returns timestamptz language plpgsql security definer set search_path = public as $$
declare r timestamptz;
begin
  insert into submission_locks (discord_id, locked_until)
  values (p_discord, now() + make_interval(days => p_days))
  on conflict (discord_id) do update set locked_until = excluded.locked_until
  where submission_locks.locked_until <= now()
  returning locked_until into r;
  return r;
end $$;

create or replace function public.release_lock(p_discord text)
returns void language sql security definer set search_path = public as
$$ delete from submission_locks where discord_id = p_discord $$;

-- ===== RLS: клиент (anon/authenticated) не имеет доступа ни к чему, кроме чтения настроек =====
alter table public.settings enable row level security;
alter table public.applications enable row level security;
alter table public.admins enable row level security;
alter table public.admin_log enable row level security;
alter table public.submission_locks enable row level security;

revoke all on public.applications, public.admins, public.admin_log, public.submission_locks from anon, authenticated;
revoke all on public.settings from anon, authenticated;
grant select on public.settings to anon, authenticated;
drop policy if exists "settings are public read" on public.settings;
create policy "settings are public read" on public.settings for select to anon, authenticated using (true);

revoke execute on function public.try_lock(text, int) from public, anon, authenticated;
revoke execute on function public.release_lock(text) from public, anon, authenticated;
-- Все записи выполняют Edge Functions с service_role (он обходит RLS) после проверки JWT и прав.

-- ################ ЧАСТЬ 2: ТЕКСТЫ, КАРТОЧКИ, ПАРОЛЬ РЕДАКТОРА ################
create extension if not exists pgcrypto;

create table if not exists public.evu_texts(
  site text not null, key text not null, value text not null default '',
  updated_at timestamptz not null default now(), primary key(site,key));
create table if not exists public.evu_cards(
  id uuid primary key default gen_random_uuid(),
  site text not null, section text not null,
  title text not null default '', body text not null default '',
  tag text not null default '', image_url text not null default '',
  sort int not null default 0, visible boolean not null default true,
  created_at timestamptz not null default now());
create table if not exists public.evu_admin(
  id int primary key default 1 check (id = 1), pass_hash text not null);
create table if not exists public.evu_sessions(
  token text primary key, expires_at timestamptz not null);
create table if not exists public.evu_login_attempts(
  id bigserial primary key, at timestamptz not null default now(), ok boolean not null);

alter table public.evu_texts enable row level security;
alter table public.evu_cards enable row level security;
alter table public.evu_admin enable row level security;
alter table public.evu_sessions enable row level security;
alter table public.evu_login_attempts enable row level security;

drop policy if exists evu_texts_read on public.evu_texts;
create policy evu_texts_read on public.evu_texts for select to anon, authenticated using (true);
drop policy if exists evu_cards_read on public.evu_cards;
create policy evu_cards_read on public.evu_cards for select to anon, authenticated using (visible);

revoke all on public.evu_texts, public.evu_cards, public.evu_admin,
  public.evu_sessions, public.evu_login_attempts from anon, authenticated;
grant select on public.evu_texts, public.evu_cards to anon, authenticated;

create or replace function public.evu_assert(t text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if t is null or not exists (select 1 from evu_sessions where token = t and expires_at > now()) then
    raise exception 'unauthorized';
  end if;
end $$;

create or replace function public.evu_admin_set_password(p text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if length(p) < 12 then raise exception 'password too short (min 12)'; end if;
  if p like 'ВСТАВЬ%' then raise exception 'впиши свой пароль, а не подсказку'; end if;
  insert into evu_admin(id, pass_hash) values (1, crypt(p, gen_salt('bf', 12)))
  on conflict (id) do update set pass_hash = excluded.pass_hash;
  delete from evu_sessions;
end $$;

-- 5 неверных попыток за 15 минут блокируют вход на 15 минут
create or replace function public.evu_login(p text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare h text; tok text;
begin
  if (select count(*) from evu_login_attempts where at > now() - interval '15 minutes' and not ok) >= 5 then
    raise exception 'locked';
  end if;
  perform pg_sleep(0.6);
  select pass_hash into h from evu_admin where id = 1;
  if h is null or crypt(coalesce(p,''), h) <> h then
    -- не raise exception: ошибка откатила бы запись о неудачной попытке и блокировка не сработала бы
    insert into evu_login_attempts(ok) values (false);
    return null;
  end if;
  delete from evu_login_attempts where at < now() - interval '1 day';
  delete from evu_sessions where expires_at < now();
  tok := encode(gen_random_bytes(32), 'hex');
  insert into evu_sessions(token, expires_at) values (tok, now() + interval '8 hours');
  insert into evu_login_attempts(ok) values (true);
  return tok;
end $$;

create or replace function public.evu_admin_logout(t text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin delete from evu_sessions where token = t; end $$;

create or replace function public.evu_admin_cards(t text, s text) returns setof public.evu_cards
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform evu_assert(t);
  return query select * from evu_cards where site = s order by sort, created_at;
end $$;

create or replace function public.evu_admin_save_card(t text, c jsonb) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare rid uuid;
begin
  perform evu_assert(t);
  if coalesce(c->>'site','') = '' or coalesce(c->>'section','') = '' then raise exception 'bad_request'; end if;
  if length(coalesce(c->>'title','')) > 200 or length(coalesce(c->>'body','')) > 5000
     or length(coalesce(c->>'tag','')) > 60 then raise exception 'too_long'; end if;
  if coalesce(c->>'image_url','') <> '' and (c->>'image_url') !~ '^https://' then raise exception 'bad_image_url'; end if;
  if coalesce(c->>'id','') = '' then
    insert into evu_cards(site, section, title, body, tag, image_url, sort, visible)
    values (c->>'site', c->>'section', coalesce(c->>'title',''), coalesce(c->>'body',''),
            coalesce(c->>'tag',''), coalesce(c->>'image_url',''),
            coalesce((c->>'sort')::int, 0), coalesce((c->>'visible')::boolean, true))
    returning id into rid;
  else
    update evu_cards set title = coalesce(c->>'title',''), body = coalesce(c->>'body',''),
      tag = coalesce(c->>'tag',''), image_url = coalesce(c->>'image_url',''),
      sort = coalesce((c->>'sort')::int, 0), visible = coalesce((c->>'visible')::boolean, true)
    where id = (c->>'id')::uuid returning id into rid;
  end if;
  return rid;
end $$;

create or replace function public.evu_admin_delete_card(t text, i uuid) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin perform evu_assert(t); delete from evu_cards where id = i; end $$;

create or replace function public.evu_admin_save_text(t text, s text, k text, v text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform evu_assert(t);
  if length(coalesce(v,'')) > 5000 or length(coalesce(k,'')) > 100 then raise exception 'too_long'; end if;
  insert into evu_texts(site, key, value) values (s, k, coalesce(v,''))
  on conflict (site, key) do update set value = excluded.value, updated_at = now();
end $$;

create or replace function public.evu_admin_reset_text(t text, s text, k text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin perform evu_assert(t); delete from evu_texts where site = s and key = k; end $$;

revoke all on function public.evu_assert(text) from public, anon, authenticated;
revoke all on function public.evu_admin_set_password(text) from public, anon, authenticated;
grant execute on function public.evu_login(text), public.evu_admin_logout(text),
  public.evu_admin_cards(text, text), public.evu_admin_save_card(text, jsonb),
  public.evu_admin_delete_card(text, uuid), public.evu_admin_save_text(text, text, text, text),
  public.evu_admin_reset_text(text, text, text) to anon, authenticated;

-- ################ ЧАСТЬ 3: ШТАБ (HQ): личные дела, звания, медали, наказания, коды (с защитой от перегрузки и инъекций) ################
-- Вход: Discord (Supabase Auth). Все действия идут через функции hq_*, которые сами проверяют роль.
-- Роли: cadet, soldier, officer (наказания и медали), commander (+ повышения), director (всё),
--       admin (не в составе, ведёт нарушения игровых правил).

create table if not exists public.hq_settings (
  id int primary key default 1 check (id = 1),
  allow_upload boolean not null default true,        -- свои аватарки файлом
  allow_url boolean not null default true,           -- свои аватарки ссылкой
  roster_for_members boolean not null default true   -- кадеты и солдаты видят состав
);
insert into public.hq_settings (id) values (1) on conflict do nothing;

create table if not exists public.hq_ranks (
  id uuid primary key default gen_random_uuid(),
  unit text not null default '', name text not null, short text not null default '',
  sort int not null default 0, color text not null default '#ffffff',
  created_at timestamptz not null default now());
create table if not exists public.hq_medals (
  id uuid primary key default gen_random_uuid(),
  name text not null, description text not null default '', glyph text not null default 'star',
  color text not null default '#d9d9d9', image_url text not null default '',
  tier int not null default 1 check (tier between 1 and 5), sort int not null default 0,
  created_at timestamptz not null default now());
create table if not exists public.hq_punish_types (
  id uuid primary key default gen_random_uuid(),
  name text not null, description text not null default '',
  severity int not null default 1 check (severity between 1 and 5),
  days int check (days is null or days between 1 and 3650),
  color text not null default '#ff8a8a', sort int not null default 0,
  created_at timestamptz not null default now());
create table if not exists public.hq_avatars (
  id uuid primary key default gen_random_uuid(),
  name text not null, kind text not null default 'generated' check (kind in ('generated','image')),
  bg text not null default '#111111', fg text not null default '#f0f0f0',
  glyph text not null default 'logo', image_url text not null default '',
  sort int not null default 0, created_at timestamptz not null default now());

create table if not exists public.hq_profiles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique,
  discord_id text not null default '', discord_name text not null default '',
  name text not null, roblox text not null default '',
  role text not null default 'cadet' check (role in ('cadet','soldier','officer','commander','director','admin')),
  unit text not null default '', rank_id uuid references public.hq_ranks(id) on delete set null,
  status text not null default 'active' check (status in ('active','reserve','discharged')),
  avatar_kind text not null default 'none' check (avatar_kind in ('none','preset','upload','url')),
  avatar_id uuid references public.hq_avatars(id) on delete set null,
  avatar_data text not null default '',
  bio text not null default '', staff_notes text not null default '',
  code_id uuid, joined_at timestamptz not null default now(),
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create index if not exists hq_profiles_role_idx on public.hq_profiles (role);

create table if not exists public.hq_events (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.hq_profiles(id) on delete cascade,
  kind text not null check (kind in ('join','promotion','demotion','medal','punishment','note','staff_note')),
  title text not null default '', body text not null default '',
  medal_id uuid references public.hq_medals(id) on delete set null,
  punish_id uuid references public.hq_punish_types(id) on delete set null,
  severity int, expires_at timestamptz,
  revoked boolean not null default false, revoked_by text, revoked_at timestamptz,
  issued_by uuid, issued_by_name text not null default '',
  issued_at timestamptz not null default now());
create index if not exists hq_events_profile_idx on public.hq_events (profile_id, issued_at desc);

create table if not exists public.hq_violations (
  id uuid primary key default gen_random_uuid(),
  roblox text not null, profile_id uuid references public.hq_profiles(id) on delete set null,
  rule text not null default '', description text not null default '',
  severity int not null default 1 check (severity between 1 and 5),
  status text not null default 'open' check (status in ('open','resolved','appealed')),
  evidence_url text not null default '',
  created_by_name text not null default '', created_at timestamptz not null default now(),
  resolved_at timestamptz, resolved_by_name text);
create index if not exists hq_viol_roblox_idx on public.hq_violations (lower(roblox));

create table if not exists public.hq_codes (
  id uuid primary key default gen_random_uuid(),
  code text not null, code_norm text not null unique,
  role text not null default 'cadet' check (role in ('cadet','soldier','officer','commander','director','admin')),
  unit text not null default '', rank_id uuid references public.hq_ranks(id) on delete set null,
  name_hint text not null default '', lock_name boolean not null default false, roblox_hint text not null default '',
  avatar_id uuid references public.hq_avatars(id) on delete set null,
  medal_ids uuid[] not null default '{}',
  punish_id uuid references public.hq_punish_types(id) on delete set null, punish_text text not null default '',
  start_note text not null default '', label text not null default '',
  expires_at timestamptz, max_uses int not null default 1 check (max_uses between 1 and 1000), uses int not null default 0,
  revoked boolean not null default false,
  created_by_name text not null default '', created_at timestamptz not null default now(),
  last_used_at timestamptz);

create table if not exists public.hq_log (
  id bigserial primary key, at timestamptz not null default now(),
  actor text not null default '', action text not null, target text not null default '',
  details jsonb not null default '{}'::jsonb);
create index if not exists hq_log_at_idx on public.hq_log (at desc);
create table if not exists public.hq_attempts (
  id bigserial primary key, at timestamptz not null default now(), user_id uuid, ok boolean not null);

alter table public.hq_settings enable row level security;
alter table public.hq_ranks enable row level security;
alter table public.hq_medals enable row level security;
alter table public.hq_punish_types enable row level security;
alter table public.hq_avatars enable row level security;
alter table public.hq_profiles enable row level security;
alter table public.hq_events enable row level security;
alter table public.hq_violations enable row level security;
alter table public.hq_codes enable row level security;
alter table public.hq_log enable row level security;
alter table public.hq_attempts enable row level security;
revoke all on public.hq_settings, public.hq_ranks, public.hq_medals, public.hq_punish_types, public.hq_avatars,
  public.hq_profiles, public.hq_events, public.hq_violations, public.hq_codes, public.hq_log, public.hq_attempts
  from anon, authenticated;
-- Политик нет: прямого доступа к таблицам у клиента нет вообще, только через функции hq_*.

-- ---------- защита: лимиты частоты, ограничения размеров, миниатюры аватарок ----------
alter table public.hq_profiles add column if not exists avatar_thumb text not null default '';
alter table public.hq_settings alter column allow_url set default false;  -- аватарки по ссылке выключены по умолчанию (слежка по IP)

create table if not exists public.hq_rl (
  user_id uuid not null, bucket text not null, win timestamptz not null, n int not null default 0,
  primary key (user_id, bucket, win));
alter table public.hq_rl enable row level security;
revoke all on public.hq_rl from anon, authenticated;

-- Ограничения на уровне таблиц: даже ошибка в коде не позволит записать гигантские данные
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'hq_profiles_len') then
    alter table public.hq_profiles add constraint hq_profiles_len check (
      length(name) between 1 and 40 and length(roblox) <= 40 and length(discord_name) <= 80 and length(discord_id) <= 25 and length(unit) <= 40
      and length(bio) <= 1000 and length(staff_notes) <= 3000 and length(avatar_data) <= 40000 and length(avatar_thumb) <= 8000);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'hq_events_len') then
    alter table public.hq_events add constraint hq_events_len check (length(title) <= 200 and length(body) <= 3000 and length(issued_by_name) <= 80);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'hq_violations_len') then
    alter table public.hq_violations add constraint hq_violations_len check (length(roblox) <= 40 and length(rule) <= 200 and length(description) <= 3000 and length(evidence_url) <= 500);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'hq_codes_len') then
    alter table public.hq_codes add constraint hq_codes_len check (length(name_hint) <= 40 and length(roblox_hint) <= 40 and length(punish_text) <= 1000 and length(start_note) <= 1000 and length(label) <= 80 and length(unit) <= 40);
  end if;
end $$;

-- Таймаут запроса для всех клиентских запросов: тяжёлый запрос не сможет держать базу
do $$
begin
  begin
    execute 'alter role authenticated set statement_timeout = ''6s''';
  exception when others then
    raise notice 'statement_timeout для роли authenticated не задан: %', sqlerrm;
  end;
end $$;

-- ---------- служебные функции ----------
create or replace function public.hq_level(r text) returns int language sql immutable as $$
  select case r when 'cadet' then 1 when 'soldier' then 2 when 'officer' then 3 when 'commander' then 4 when 'director' then 5 else 0 end $$;

create or replace function public.hq_err(c text, m text) returns jsonb language sql immutable as $$
  select jsonb_build_object('ok', false, 'error', c, 'message', m) $$;

create or replace function public.hq_me() returns public.hq_profiles
language sql stable security definer set search_path = public, extensions as $$
  select * from hq_profiles where user_id = auth.uid() limit 1 $$;

create or replace function public.hq_logw(actor text, act text, target text, det jsonb default '{}'::jsonb) returns void
language sql security definer set search_path = public, extensions as $$
  insert into hq_log(actor, action, target, details) values (left(coalesce(actor,''),80), act, left(coalesce(target,''),120), coalesce(det,'{}'::jsonb)) $$;

create or replace function public.hq_gen_code() returns text language plpgsql security definer set search_path = public, extensions as $$
declare alpha text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; b bytea; s text := ''; i int; c text;
begin
  loop
    b := gen_random_bytes(12); s := '';
    for i in 0..11 loop s := s || substr(alpha, (get_byte(b, i) % 32) + 1, 1); end loop;
    c := 'EVU-' || substr(s,1,4) || '-' || substr(s,5,4) || '-' || substr(s,9,4);
    exit when not exists (select 1 from hq_codes where code_norm = replace(c, '-', ''));
  end loop;
  return c;
end $$;

create or replace function public.hq_ok_color(c text) returns boolean language sql immutable as $$ select c ~ '^#[0-9a-fA-F]{6}$' $$;
create or replace function public.hq_ok_glyph(g text) returns boolean language sql immutable as $$
  select g = any (array['logo','initials','star','chevron','shield','skull','cross','diamond','bolt','atom','crown','eye']) $$;

-- Проверка формы входных данных ДО любых приведений типов: неверный uuid, число, дата или булево
-- не вызовут SQL-ошибку с внутренними подробностями, а вернут обычный ответ bad_request.
create or replace function public.hq_bad_input(o jsonb, d int default 0) returns boolean
language plpgsql immutable set search_path = public, extensions as $$
declare k text; v jsonb; t text; s text;
  uu text := '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
begin
  if o is null then return false; end if;
  if jsonb_typeof(o) <> 'object' then return true; end if;
  for k, v in select key, value from jsonb_each(o) loop
    t := jsonb_typeof(v);
    if t = 'null' then continue; end if;
    s := v #>> '{}';
    if k = 'id' or k ~ '_id$' then
      if t <> 'string' or (s <> '' and s !~* uu) then return true; end if;
    elsif k = 'medal_ids' then
      if t <> 'array' or exists (select 1 from jsonb_array_elements_text(v) x where x !~* uu) then return true; end if;
    elsif k in ('count','days','sort','severity','tier','limit','max_uses','expires_days') then
      if t not in ('number','string') or (s <> '' and s !~ '^-?[0-9]{1,9}$') then return true; end if;
    elsif k in ('joined_at','issued_at','expires_at') then
      if t <> 'string' or (s <> '' and s !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9:.+Z-]{1,30})?$') then return true; end if;
    elsif k in ('lock_name','revoke','delete','all','reset','visible','revoked','allow_upload','allow_url','roster_for_members') then
      if t <> 'boolean' and not (t = 'string' and s in ('true','false')) then return true; end if;
    elsif t = 'object' and k in ('row','patch','event') then
      if d >= 1 or hq_bad_input(v, d + 1) then return true; end if;
    end if;
  end loop;
  return false;
end $$;

-- Лимит частоты на пользователя (окно 1 минута) и потолок размера запроса. Счётчик должен сохраняться,
-- поэтому функция не бросает ошибку, а возвращает ответ с ошибкой (или null, если всё в порядке).
create or replace function public.hq_guard(b_name text, lim int, p jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare w timestamptz := to_timestamp(floor(extract(epoch from now()) / 60) * 60); c int;
begin
  if p is not null and octet_length(p::text) > 120000 then return hq_err('too_large','Слишком большой запрос.'); end if;
  insert into hq_rl (user_id, bucket, win, n) values (auth.uid(), b_name, w, 1)
  on conflict (user_id, bucket, win) do update set n = hq_rl.n + 1 returning n into c;
  if random() < 0.02 then delete from hq_rl where win < now() - interval '2 hours'; end if;
  if c > lim then return hq_err('rate_limited','Слишком много запросов. Подожди минуту и повтори.'); end if;
  if hq_bad_input(p) then return hq_err('bad_request','Некорректные данные запроса.'); end if;
  return null;
end $$;

-- Начальные справочники (только если пусто): звания по подразделениям, медали, наказания, аватары
do $$
begin
  if not exists (select 1 from public.hq_ranks) then
    insert into public.hq_ranks (unit, name, sort) values
      ('', 'Директор', 100),
      ('SGA','Кадет',1),('SGA','Рядовой',2),('SGA','Ефрейтор',3),('SGA','Оперативник',4),('SGA','Мл. офицер',5),('SGA','Офицер',6),
      ('SGA','Агент',7),('SGA','Спец агент',8),('SGA','Экзо солдат',9),('SGA','Командир',10),
      ('SOF','Кадет',1),('SOF','Рядовой',2),('SOF','Ефрейтор',3),('SOF','Оперативник',4),('SOF','Мл. офицер',5),('SOF','Офицер',6),
      ('SOF','Командир',7),('SOF','Зам лидера',8),('SOF','Лидер',9),
      ('ETD','Кадет',1),('ETD','Рядовой',2),('ETD','Ефрейтор',3),('ETD','Оперативник',4),('ETD','Мл. офицер',5),('ETD','Офицер',6),
      ('ETD','Командир',7),('ETD','Зам лидера',8),('ETD','Лидер',9),
      ('Eclipse','Кадет',1),('Eclipse','Оперативник',2);
  end if;
  if not exists (select 1 from public.hq_medals) then
    insert into public.hq_medals (name, description, glyph, color, tier, sort) values
      ('За службу','Выдаётся за безупречную службу.','star','#d9d9d9',1,1),
      ('За отвагу','Выдаётся за смелость в бою.','cross','#e6c36a',2,2),
      ('Ветеран EVU','Выдаётся за долгую службу.','shield','#c9c9c9',2,3),
      ('Герой EVU','Высшая награда организации.','crown','#ffd86b',3,4);
  end if;
  if not exists (select 1 from public.hq_punish_types) then
    insert into public.hq_punish_types (name, description, severity, days, color, sort) values
      ('Предупреждение','Устное замечание.',1,14,'#cfcfcf',1),
      ('Выговор','Письменное замечание в деле.',2,30,'#e6c36a',2),
      ('Строгий выговор','Серьёзное нарушение устава.',3,60,'#ff9f5a',3),
      ('Отстранение','Временное отстранение от службы.',4,14,'#ff7a7a',4),
      ('Разжалование','Снижение в звании.',5,null,'#ff5a5a',5);
  end if;
  if not exists (select 1 from public.hq_avatars) then
    insert into public.hq_avatars (name, kind, bg, fg, glyph, sort) values
      ('EVU','generated','#0a0a0a','#f0f0f0','logo',1),
      ('Инициалы','generated','#1a1a1a','#f0f0f0','initials',2),
      ('Щит','generated','#222222','#d9d9d9','shield',3),
      ('Шеврон','generated','#2a2a2a','#ffffff','chevron',4),
      ('Молния','generated','#101010','#e6c36a','bolt',5),
      ('Череп','generated','#1c1c1c','#ff8a8a','skull',6);
  end if;
end $$;

-- ---------- чтение: старт, состав, личное дело ----------
create or replace function public.hq_init_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  select * into st from hq_settings where id = 1;
  return jsonb_build_object('ok', true,
    'me', case when me.id is null then null else to_jsonb(me) - 'user_id' - 'staff_notes' - 'avatar_thumb' end,
    'settings', to_jsonb(st) - 'id',
    'ranks', coalesce((select jsonb_agg(to_jsonb(r) order by r.unit, r.sort) from hq_ranks r), '[]'),
    'medals', coalesce((select jsonb_agg(to_jsonb(m) order by m.sort, m.name) from hq_medals m), '[]'),
    'punish', coalesce((select jsonb_agg(to_jsonb(x) order by x.sort, x.name) from hq_punish_types x), '[]'),
    'avatars', coalesce((select jsonb_agg(to_jsonb(a) order by a.sort, a.name) from hq_avatars a), '[]'));
end $$;

create or replace function public.hq_roster_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings; staff boolean;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  select * into st from hq_settings where id = 1;
  staff := hq_level(me.role) >= 3 or me.role = 'admin';
  if not st.roster_for_members and not staff then return hq_err('forbidden','Состав скрыт настройками.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object('id', x.id, 'name', x.name, 'roblox', x.roblox, 'role', x.role, 'unit', x.unit,
        'status', x.status, 'rank_id', x.rank_id, 'avatar_kind', x.avatar_kind, 'avatar_id', x.avatar_id, 'avatar_data', case when x.avatar_kind = 'upload' then x.avatar_thumb else x.avatar_data end,
        'medals', (select count(*) from hq_events e where e.profile_id = x.id and e.kind = 'medal' and not e.revoked),
        'punish', case when staff then (select count(*) from hq_events e where e.profile_id = x.id and e.kind = 'punishment' and not e.revoked
                     and (e.expires_at is null or e.expires_at > now())) else null end)
      order by hq_level(x.role) desc, (select sort from hq_ranks r where r.id = x.rank_id) desc nulls last, x.name)
    from (select * from hq_profiles where role <> 'admin' or (me.role = 'director' and coalesce((p->>'all')::boolean, false)) limit 1000) x), '[]'));
end $$;

create or replace function public.hq_profile_get_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; selfv boolean; staff boolean; dir boolean;
        prof jsonb; ev jsonb; vi jsonb; tid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  begin tid := coalesce(nullif(p->>'id','')::uuid, me.id); exception when others then return hq_err('bad_request','Некорректный id.'); end;
  select * into t from hq_profiles where id = tid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  selfv := t.id = me.id; dir := me.role = 'director'; staff := hq_level(me.role) >= 3;
  if t.role = 'admin' and not (selfv or dir) then return hq_err('not_found','Личное дело не найдено.'); end if;

  prof := to_jsonb(t) - 'user_id' - 'code_id' - 'avatar_thumb';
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
    from (select * from hq_events where profile_id = t.id order by issued_at desc limit 500) e
    where true
      and (dir
           or (selfv and e.kind <> 'staff_note')
           or (staff and not selfv)
           or (not selfv and not staff and e.kind in ('join','promotion','demotion','medal','note') and not e.revoked));
  end if;

  if selfv or me.role in ('admin','director') then
    select coalesce(jsonb_agg(to_jsonb(v) order by v.created_at desc), '[]'::jsonb) into vi from hq_violations v
    where v.profile_id = t.id or (t.roblox <> '' and lower(v.roblox) = lower(t.roblox));
  else vi := '[]'::jsonb; end if;

  return jsonb_build_object('ok', true, 'profile', prof, 'events', ev, 'violations', vi,
    'can', jsonb_build_object(
      'issue', staff and t.role <> 'admin' and (dir or hq_level(t.role) < hq_level(me.role)),
      'promote', hq_level(me.role) >= 4 and t.role <> 'admin' and (dir or hq_level(t.role) < hq_level(me.role)),
      'self', selfv));
end $$;

-- ---------- вступление по коду ----------
create or replace function public.hq_claim_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare cn text; c public.hq_codes; nm text; rb text; pid uuid; mid uuid; m public.hq_medals; pt public.hq_punish_types; dn text; did text; uid uuid := auth.uid();
begin
  if uid is null then return hq_err('unauthorized','Требуется вход через Discord.'); end if;
  if exists (select 1 from hq_profiles where user_id = uid) then return hq_err('has_profile','У тебя уже есть личное дело.'); end if;
  if (select count(*) from hq_attempts where user_id = uid and not ok and at > now() - interval '15 minutes') >= 5 then
    return hq_err('locked','Слишком много неверных кодов. Подожди 15 минут.');
  end if;
  if random() < 0.05 then delete from hq_attempts where at < now() - interval '1 day'; end if;
  cn := upper(regexp_replace(coalesce(p->>'code',''), '[^A-Za-z0-9]', '', 'g'));
  select * into c from hq_codes where code_norm = cn for update;
  if c.id is null or c.revoked or c.uses >= c.max_uses or (c.expires_at is not null and c.expires_at <= now()) then
    insert into hq_attempts(user_id, ok) values (uid, false);
    return hq_err('bad_code','Код недействителен, истёк или уже использован.');
  end if;
  nm := left(btrim(coalesce(nullif(case when c.lock_name then c.name_hint end, ''), p->>'name', c.name_hint, '')), 40);
  rb := left(btrim(coalesce(nullif(c.roblox_hint, ''), p->>'roblox', '')), 40);
  if length(nm) < 2 then return hq_err('bad_name','Укажи имя или позывной (от 2 символов).'); end if;
  if c.role <> 'admin' and length(rb) < 3 then return hq_err('bad_roblox','Укажи ник в Roblox (от 3 символов).'); end if;
  dn := left(coalesce(auth.jwt()->'user_metadata'->'custom_claims'->>'global_name', auth.jwt()->'user_metadata'->>'full_name', auth.jwt()->'user_metadata'->>'name', ''), 80);
  did := left(coalesce(auth.jwt()->'user_metadata'->>'provider_id', auth.jwt()->'user_metadata'->>'sub', ''), 25);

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
end $$;

-- ---------- свой профиль: описание и аватар ----------
create or replace function public.hq_update_own_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); st public.hq_settings; k text; d text; th text; aid uuid; tid uuid; tgt public.hq_profiles;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  select * into st from hq_settings where id = 1;
  tgt := me;
  -- офицеры и выше могут сбросить чужую аватарку (за нарушение), только вниз по иерархии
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
      if not st.allow_upload and me.role <> 'director' then return hq_err('forbidden','Загрузка аватарок отключена.'); end if;
      if d !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' or length(d) > 40000 then return hq_err('bad_avatar','Нужна картинка PNG, JPEG или WEBP до 30 КБ.'); end if;
      th := coalesce(p->>'avatar_thumb', '');
      if th <> '' and (th !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' or length(th) > 8000) then return hq_err('bad_avatar','Некорректная миниатюра аватарки.'); end if;
      if th = '' and tgt.avatar_data = d then th := tgt.avatar_thumb; end if;
      update hq_profiles set avatar_kind = 'upload', avatar_id = null, avatar_data = d, avatar_thumb = th, updated_at = now() where id = tgt.id;
    elsif k = 'url' then
      d := btrim(coalesce(p->>'avatar_data',''));
      if not st.allow_url and me.role <> 'director' then return hq_err('forbidden','Аватарки по ссылке отключены.'); end if;
      if d !~ '^https://[^\s]+$' or length(d) > 500 then return hq_err('bad_avatar','Нужна ссылка https:// на картинку.'); end if;
      update hq_profiles set avatar_kind = 'url', avatar_id = null, avatar_data = d, avatar_thumb = '', updated_at = now() where id = tgt.id;
    else return hq_err('bad_avatar','Неизвестный тип аватарки.'); end if;
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- действия офицеров и командиров ----------
-- Правило: действовать можно только над теми, чья роль НИЖЕ твоей (директор: над любыми). Админы не в составе.
create or replace function public.hq_issue_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; k text := p->>'kind'; txt text := left(btrim(coalesce(p->>'text','')), 1000);
        m public.hq_medals; pt public.hq_punish_types; d int; eid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  if hq_level(me.role) < 3 then return hq_err('forbidden','Для этого нужна роль офицера или выше.'); end if;
  select * into t from hq_profiles where id = nullif(p->>'profile_id','')::uuid;
  if t.id is null or t.role = 'admin' then return hq_err('not_found','Личное дело не найдено.'); end if;
  if (select count(*) from hq_events where profile_id = t.id) >= 2000 then return hq_err('limit','В деле слишком много записей (максимум 2000).'); end if;
  if me.role <> 'director' and (hq_level(t.role) >= hq_level(me.role)) then return hq_err('forbidden','Можно действовать только над теми, кто ниже тебя по роли.'); end if;
  if k = 'medal' then
    select * into m from hq_medals where id = nullif(p->>'ref_id','')::uuid;
    if m.id is null then return hq_err('bad_request','Выбери медаль.'); end if;
    insert into hq_events (profile_id, kind, title, body, medal_id, issued_by, issued_by_name) values (t.id, 'medal', m.name, txt, m.id, me.id, me.name) returning id into eid;
  elsif k = 'punishment' then
    select * into pt from hq_punish_types where id = nullif(p->>'ref_id','')::uuid;
    if pt.id is null then return hq_err('bad_request','Выбери вид наказания.'); end if;
    if length(txt) < 3 then return hq_err('bad_request','Укажи причину (от 3 символов).'); end if;
    d := coalesce(nullif(p->>'days','')::int, pt.days);
    if d is not null and (d < 1 or d > 3650) then return hq_err('bad_request','Срок от 1 до 3650 дней.'); end if;
    insert into hq_events (profile_id, kind, title, body, punish_id, severity, expires_at, issued_by, issued_by_name)
    values (t.id, 'punishment', pt.name, txt, pt.id, pt.severity, case when d is null then null else now() + make_interval(days => d) end, me.id, me.name) returning id into eid;
  elsif k in ('note','staff_note') then
    if length(txt) < 2 then return hq_err('bad_request','Напиши текст записи.'); end if;
    insert into hq_events (profile_id, kind, title, body, issued_by, issued_by_name)
    values (t.id, k, case when k = 'note' then 'Запись в деле' else 'Закрытая заметка' end, txt, me.id, me.name) returning id into eid;
  else return hq_err('bad_request','Неизвестный вид записи.'); end if;
  perform hq_logw(me.name, 'issue_' || k, t.name, jsonb_build_object('event', eid));
  return jsonb_build_object('ok', true, 'id', eid);
end $$;

create or replace function public.hq_promote_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; nr public.hq_ranks; orr public.hq_ranks; kind text; u text;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  if hq_level(me.role) < 4 then return hq_err('forbidden','Повышать может командир или директор.'); end if;
  select * into t from hq_profiles where id = nullif(p->>'profile_id','')::uuid;
  if t.id is null or t.role = 'admin' then return hq_err('not_found','Личное дело не найдено.'); end if;
  if (select count(*) from hq_events where profile_id = t.id) >= 2000 then return hq_err('limit','В деле слишком много записей (максимум 2000).'); end if;
  if me.role <> 'director' and hq_level(t.role) >= hq_level(me.role) then return hq_err('forbidden','Можно действовать только над теми, кто ниже тебя по роли.'); end if;
  select * into nr from hq_ranks where id = nullif(p->>'rank_id','')::uuid;
  if nr.id is null then return hq_err('bad_request','Выбери звание.'); end if;
  select * into orr from hq_ranks where id = t.rank_id;
  u := coalesce(nullif(btrim(p->>'unit'), ''), t.unit);
  kind := case when orr.id is null or nr.sort >= orr.sort then 'promotion' else 'demotion' end;
  update hq_profiles set rank_id = nr.id, unit = left(u, 40), updated_at = now() where id = t.id;
  insert into hq_events (profile_id, kind, title, body, issued_by, issued_by_name)
  values (t.id, kind, coalesce(orr.name, 'Без звания') || ' → ' || nr.name, left(btrim(coalesce(p->>'text','')), 1000), me.id, me.name);
  perform hq_logw(me.name, kind, t.name, jsonb_build_object('from', orr.name, 'to', nr.name));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.hq_revoke_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); e public.hq_events; t public.hq_profiles; rv boolean := coalesce((p->>'revoke')::boolean, true);
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null then return hq_err('no_profile','Сначала введи код доступа.'); end if;
  if hq_level(me.role) < 3 then return hq_err('forbidden','Для этого нужна роль офицера или выше.'); end if;
  select * into e from hq_events where id = nullif(p->>'event_id','')::uuid;
  if e.id is null then return hq_err('not_found','Запись не найдена.'); end if;
  if e.kind not in ('medal','punishment','note','staff_note') then return hq_err('bad_request','Эту запись отменить нельзя: для званий используй повышение.'); end if;
  select * into t from hq_profiles where id = e.profile_id;
  if me.role <> 'director' then
    if hq_level(t.role) >= hq_level(me.role) then return hq_err('forbidden','Можно действовать только над теми, кто ниже тебя по роли.'); end if;
    if me.role = 'officer' and e.issued_by is distinct from me.id then return hq_err('forbidden','Офицер отменяет только свои записи.'); end if;
  end if;
  update hq_events set revoked = rv, revoked_by = case when rv then me.name else null end, revoked_at = case when rv then now() else null end where id = e.id;
  perform hq_logw(me.name, case when rv then 'revoke' else 'restore' end, t.name, jsonb_build_object('event', e.id, 'kind', e.kind, 'title', e.title));
  return jsonb_build_object('ok', true);
end $$;

-- ---------- нарушения игровых правил (админы и директор) ----------
create or replace function public.hq_viol_list_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); q text := left(replace(replace(replace(lower(btrim(coalesce(p->>'q',''))), '\', '\\'), '%', '\%'), '_', '\_'), 60);
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(to_jsonb(v) order by v.created_at desc) from (
      select * from hq_violations where (nullif(p->>'status','') is null or status = p->>'status')
        and (q = '' or lower(roblox) like '%' || q || '%' escape '\' or lower(rule) like '%' || q || '%' escape '\')
      order by created_at desc limit 500) v), '[]'));
end $$;

create or replace function public.hq_viol_save_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); vid uuid := nullif(p->>'id','')::uuid; rb text := left(btrim(coalesce(p->>'roblox','')), 40);
        sev int := coalesce(nullif(p->>'severity','')::int, 1); stt text := coalesce(nullif(p->>'status',''), 'open'); ev text := btrim(coalesce(p->>'evidence_url',''));
        pid uuid := nullif(p->>'profile_id','')::uuid; r uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  if length(rb) < 3 then return hq_err('bad_request','Укажи ник нарушителя в Roblox.'); end if;
  if sev not between 1 and 5 or stt not in ('open','resolved','appealed') then return hq_err('bad_request','Неверная тяжесть или статус.'); end if;
  if ev <> '' and (ev !~ '^https://[^\s]+$' or length(ev) > 500) then return hq_err('bad_request','Ссылка на доказательство должна начинаться с https://'); end if;
  if pid is not null and not exists (select 1 from hq_profiles where id = pid) then pid := null; end if;
  if vid is null then
    insert into hq_violations (roblox, profile_id, rule, description, severity, status, evidence_url, created_by_name)
    values (rb, pid, left(coalesce(p->>'rule',''), 200), left(coalesce(p->>'description',''), 3000), sev, stt, ev, me.name) returning id into r;
  else
    update hq_violations set roblox = rb, profile_id = pid, rule = left(coalesce(p->>'rule',''), 200), description = left(coalesce(p->>'description',''), 3000),
      severity = sev, status = stt, evidence_url = ev,
      resolved_at = case when stt = 'resolved' then coalesce(resolved_at, now()) else null end,
      resolved_by_name = case when stt = 'resolved' then coalesce(resolved_by_name, me.name) else null end
    where id = vid returning id into r;
    if r is null then return hq_err('not_found','Запись не найдена.'); end if;
  end if;
  perform hq_logw(me.name, 'violation', rb, jsonb_build_object('id', r, 'status', stt));
  return jsonb_build_object('ok', true, 'id', r);
end $$;

create or replace function public.hq_viol_delete_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  delete from hq_violations where id = nullif(p->>'id','')::uuid;
  perform hq_logw(me.name, 'violation_delete', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $$;

-- ---------- только директор: полное редактирование ----------
create or replace function public.hq_profile_update_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles; pt jsonb := coalesce(p->'patch', '{}'::jsonb); nr text; nk text; ka text;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  select * into t from hq_profiles where id = nullif(p->>'id','')::uuid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  if pt ? 'role' then
    nr := pt->>'role';
    if nr not in ('cadet','soldier','officer','commander','director','admin') then return hq_err('bad_request','Неизвестная роль.'); end if;
    if t.role = 'director' and nr <> 'director' and (select count(*) from hq_profiles where role = 'director') < 2 then
      return hq_err('last_director','Нельзя снять последнего директора.');
    end if;
  end if;
  if pt ? 'status' and (pt->>'status') not in ('active','reserve','discharged') then return hq_err('bad_request','Неизвестный статус.'); end if;
  if pt ? 'name' and length(btrim(pt->>'name')) < 2 then return hq_err('bad_request','Имя от 2 символов.'); end if;
  if pt ? 'avatar_kind' then
    ka := pt->>'avatar_kind';
    if ka not in ('none','preset','upload','url') then return hq_err('bad_request','Неизвестный тип аватарки.'); end if;
    if ka = 'upload' and ((pt->>'avatar_data') !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' or length(pt->>'avatar_data') > 40000) then return hq_err('bad_avatar','Нужна картинка PNG, JPEG или WEBP до 30 КБ.'); end if;
    if ka = 'url' and ((pt->>'avatar_data') !~ '^https://[^\s]+$' or length(pt->>'avatar_data') > 500) then return hq_err('bad_avatar','Нужна ссылка https:// на картинку.'); end if;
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
    avatar_thumb = case when pt ? 'avatar_kind' then (case when pt->>'avatar_kind' = 'upload' and coalesce(pt->>'avatar_thumb','') ~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$' and length(pt->>'avatar_thumb') <= 8000 then pt->>'avatar_thumb' when pt->>'avatar_kind' = 'upload' and avatar_data = pt->>'avatar_data' then avatar_thumb else '' end) else avatar_thumb end,
    updated_at = now()
  where id = t.id;
  perform hq_logw(me.name, 'profile_edit', t.name, jsonb_build_object('fields', (select jsonb_agg(k) from jsonb_object_keys(pt) k)));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.hq_profile_delete_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); t public.hq_profiles;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  select * into t from hq_profiles where id = nullif(p->>'id','')::uuid;
  if t.id is null then return hq_err('not_found','Личное дело не найдено.'); end if;
  if t.role = 'director' and (select count(*) from hq_profiles where role = 'director') < 2 then return hq_err('last_director','Нельзя удалить последнего директора.'); end if;
  delete from hq_profiles where id = t.id;
  perform hq_logw(me.name, 'profile_delete', t.name);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.hq_event_save_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); e jsonb := coalesce(p->'event', '{}'::jsonb); eid uuid := nullif(e->>'id','')::uuid; r uuid; kd text := e->>'kind';
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if kd not in ('join','promotion','demotion','medal','punishment','note','staff_note') then return hq_err('bad_request','Неизвестный вид записи.'); end if;
  if eid is null then
    if not exists (select 1 from hq_profiles where id = nullif(e->>'profile_id','')::uuid) then return hq_err('not_found','Личное дело не найдено.'); end if;
    insert into hq_events (profile_id, kind, title, body, medal_id, punish_id, severity, expires_at, revoked, issued_by_name, issued_at)
    values ((e->>'profile_id')::uuid, kd, left(coalesce(e->>'title',''), 200), left(coalesce(e->>'body',''), 3000),
            (select id from hq_medals where id = nullif(e->>'medal_id','')::uuid), (select id from hq_punish_types where id = nullif(e->>'punish_id','')::uuid),
            nullif(e->>'severity','')::int, nullif(e->>'expires_at','')::timestamptz, coalesce((e->>'revoked')::boolean, false),
            left(coalesce(nullif(e->>'issued_by_name',''), me.name), 80), coalesce(nullif(e->>'issued_at','')::timestamptz, now()))
    returning id into r;
  else
    update hq_events set kind = kd, title = left(coalesce(e->>'title',''), 200), body = left(coalesce(e->>'body',''), 3000),
      medal_id = (select id from hq_medals where id = nullif(e->>'medal_id','')::uuid), punish_id = (select id from hq_punish_types where id = nullif(e->>'punish_id','')::uuid),
      severity = nullif(e->>'severity','')::int, expires_at = nullif(e->>'expires_at','')::timestamptz,
      revoked = coalesce((e->>'revoked')::boolean, false), issued_by_name = left(coalesce(e->>'issued_by_name',''), 80),
      issued_at = coalesce(nullif(e->>'issued_at','')::timestamptz, issued_at)
    where id = eid returning id into r;
    if r is null then return hq_err('not_found','Запись не найдена.'); end if;
  end if;
  perform hq_logw(me.name, 'event_edit', coalesce(e->>'title',''), jsonb_build_object('id', r));
  return jsonb_build_object('ok', true, 'id', r);
end $$;

create or replace function public.hq_event_delete_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  delete from hq_events where id = nullif(p->>'id','')::uuid;
  perform hq_logw(me.name, 'event_delete', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $$;

-- Справочники: звания, медали, виды наказаний, аватарки (создание, правка, удаление)
create or replace function public.hq_catalog_save_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); tb text := p->>'table'; r jsonb := coalesce(p->'row', '{}'::jsonb); rid uuid := nullif(r->>'id','')::uuid; o uuid;
        nm text := left(btrim(coalesce(r->>'name','')), 80);
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if length(nm) < 1 then return hq_err('bad_request','Укажи название.'); end if;
  if r ? 'color' and not hq_ok_color(r->>'color') then return hq_err('bad_request','Цвет в формате #RRGGBB.'); end if;
  if r ? 'glyph' and not hq_ok_glyph(r->>'glyph') then return hq_err('bad_request','Неизвестный значок.'); end if;
  if r ? 'image_url' and coalesce(r->>'image_url','') <> '' and ((r->>'image_url') !~ '^https://[^\s]+$' or length(r->>'image_url') > 500) then return hq_err('bad_request','Ссылка на картинку должна начинаться с https://'); end if;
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
    if r ? 'bg' and not hq_ok_color(r->>'bg') then return hq_err('bad_request','Цвет фона в формате #RRGGBB.'); end if;
    if r ? 'fg' and not hq_ok_color(r->>'fg') then return hq_err('bad_request','Цвет значка в формате #RRGGBB.'); end if;
    if rid is null then insert into hq_avatars (name, kind, bg, fg, glyph, image_url, sort) values (nm, coalesce(r->>'kind','generated'), coalesce(nullif(r->>'bg',''), '#111111'), coalesce(nullif(r->>'fg',''), '#f0f0f0'), coalesce(nullif(r->>'glyph',''), 'logo'), coalesce(r->>'image_url',''), coalesce(nullif(r->>'sort','')::int, 0)) returning id into o;
    else update hq_avatars set name = nm, kind = coalesce(r->>'kind','generated'), bg = coalesce(nullif(r->>'bg',''), '#111111'), fg = coalesce(nullif(r->>'fg',''), '#f0f0f0'), glyph = coalesce(nullif(r->>'glyph',''), 'logo'), image_url = coalesce(r->>'image_url',''), sort = coalesce(nullif(r->>'sort','')::int, 0) where id = rid returning id into o; end if;
  else return hq_err('bad_request','Неизвестный справочник.'); end if;
  if o is null then return hq_err('not_found','Запись не найдена.'); end if;
  perform hq_logw(me.name, 'catalog_' || tb, nm, jsonb_build_object('id', o));
  return jsonb_build_object('ok', true, 'id', o);
end $$;

create or replace function public.hq_catalog_delete_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); tb text := p->>'table'; rid uuid := nullif(p->>'id','')::uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if tb = 'ranks' then delete from hq_ranks where id = rid;
  elsif tb = 'medals' then delete from hq_medals where id = rid;
  elsif tb = 'punish' then delete from hq_punish_types where id = rid;
  elsif tb = 'avatars' then delete from hq_avatars where id = rid;
  else return hq_err('bad_request','Неизвестный справочник.'); end if;
  perform hq_logw(me.name, 'catalog_delete_' || tb, coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $$;

-- ---------- генератор кодов (директор) ----------
create or replace function public.hq_code_create_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me(); n int := least(20, greatest(1, coalesce(nullif(p->>'count','')::int, 1))); i int; c text; rk uuid := nullif(p->>'rank_id','')::uuid;
        rl text := coalesce(nullif(p->>'role',''), 'cadet'); un text := left(btrim(coalesce(p->>'unit','')), 40); nrn text := left(btrim(coalesce(p->>'new_rank_name','')), 60);
        meds uuid[]; ex timestamptz; mx int := least(1000, greatest(1, coalesce(nullif(p->>'max_uses','')::int, 1))); out jsonb := '[]'::jsonb; pid uuid := nullif(p->>'punish_id','')::uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if rl not in ('cadet','soldier','officer','commander','director','admin') then return hq_err('bad_request','Неизвестная роль.'); end if;
  if nrn <> '' then
    insert into hq_ranks (unit, name, sort) values (un, nrn, coalesce((select max(sort) from hq_ranks where unit = un), 0) + 1) returning id into rk;
  end if;
  if rk is not null and not exists (select 1 from hq_ranks where id = rk) then rk := null; end if;
  select coalesce(array_agg(m.id), '{}') into meds from hq_medals m where m.id::text in (select jsonb_array_elements_text(coalesce(p->'medal_ids', '[]'::jsonb)));
  if pid is not null and not exists (select 1 from hq_punish_types where id = pid) then pid := null; end if;
  ex := case when nullif(p->>'expires_days','') is null then null else now() + make_interval(days => least(365, greatest(1, (p->>'expires_days')::int))) end;
  for i in 1..n loop
    c := hq_gen_code();
    insert into hq_codes (code, code_norm, role, unit, rank_id, name_hint, lock_name, roblox_hint, avatar_id, medal_ids, punish_id, punish_text, start_note, label, expires_at, max_uses, created_by_name)
    values (c, replace(c, '-', ''), rl, un, rk, left(btrim(coalesce(p->>'name_hint','')), 40), coalesce((p->>'lock_name')::boolean, false), left(btrim(coalesce(p->>'roblox_hint','')), 40),
            (select id from hq_avatars where id = nullif(p->>'avatar_id','')::uuid), meds, pid, left(coalesce(p->>'punish_text',''), 1000),
            left(coalesce(p->>'start_note',''), 1000), left(coalesce(p->>'label',''), 80), ex, mx, me.name);
    out := out || to_jsonb(c);
  end loop;
  perform hq_logw(me.name, 'code_create', rl, jsonb_build_object('count', n));
  return jsonb_build_object('ok', true, 'codes', out);
end $$;

create or replace function public.hq_code_list_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((select jsonb_agg(to_jsonb(c) - 'code_norm' order by c.created_at desc) from (select * from hq_codes order by created_at desc limit 500) c), '[]'));
end $$;

create or replace function public.hq_code_revoke_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if coalesce((p->>'delete')::boolean, false) then delete from hq_codes where id = nullif(p->>'id','')::uuid;
  else update hq_codes set revoked = coalesce((p->>'revoke')::boolean, true) where id = nullif(p->>'id','')::uuid; end if;
  perform hq_logw(me.name, 'code_revoke', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $$;

-- ---------- настройки, журнал, тексты сайта ----------
create or replace function public.hq_settings_set_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  update hq_settings set
    allow_upload = case when p ? 'allow_upload' then coalesce((p->>'allow_upload')::boolean, allow_upload) else allow_upload end,
    allow_url = case when p ? 'allow_url' then coalesce((p->>'allow_url')::boolean, allow_url) else allow_url end,
    roster_for_members = case when p ? 'roster_for_members' then coalesce((p->>'roster_for_members')::boolean, roster_for_members) else roster_for_members end
  where id = 1;
  perform hq_logw(me.name, 'settings', '', p);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.hq_log_list_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((select jsonb_agg(to_jsonb(l) order by l.at desc) from (select * from hq_log order by at desc limit least(500, greatest(1, coalesce(nullif(p->>'limit','')::int, 200)))) l), '[]'));
end $$;

create or replace function public.hq_text_save_impl(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  if length(coalesce(p->>'key','')) not between 1 and 100 or length(coalesce(p->>'value','')) > 5000 then return hq_err('bad_request','Слишком длинный текст.'); end if;
  if coalesce((p->>'reset')::boolean, false) then delete from evu_texts where site = 'hq' and key = p->>'key';
  else insert into evu_texts (site, key, value) values ('hq', p->>'key', coalesce(p->>'value',''))
       on conflict (site, key) do update set value = excluded.value, updated_at = now(); end if;
  return jsonb_build_object('ok', true);
end $$;

-- Первый директор: выполняется владельцем из SQL Editor и возвращает одноразовый код (7 дней)
create or replace function public.hq_bootstrap() returns text
language plpgsql security definer set search_path = public, extensions as $$
declare c text;
begin
  if exists (select 1 from hq_profiles where role = 'director') then return 'Директор уже создан, новый код не нужен.'; end if;
  select code into c from hq_codes where role = 'director' and not revoked and uses < max_uses and (expires_at is null or expires_at > now()) limit 1;
  if c is not null then return c; end if;
  c := hq_gen_code();
  insert into hq_codes (code, code_norm, role, label, expires_at, created_by_name) values (c, replace(c, '-', ''), 'director', 'Первый директор', now() + interval '7 days', 'SQL');
  return c;
end $$;

-- Обёртка hq_init: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_init(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('read', 120, p); if g is not null then return g; end if;
  begin
    return public.hq_init_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_init: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_init_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_roster: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_roster(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('read', 120, p); if g is not null then return g; end if;
  begin
    return public.hq_roster_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_roster: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_roster_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_profile_get: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_profile_get(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('read', 120, p); if g is not null then return g; end if;
  begin
    return public.hq_profile_get_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_profile_get: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_profile_get_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_claim: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_claim(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('claim', 20, p); if g is not null then return g; end if;
  begin
    return public.hq_claim_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_claim: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_claim_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_update_own: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_update_own(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_update_own_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_update_own: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_update_own_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_issue: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_issue(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_issue_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_issue: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_issue_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_promote: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_promote(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_promote_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_promote: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_promote_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_revoke: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_revoke(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_revoke_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_revoke: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_revoke_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_viol_list: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_viol_list(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('read', 120, p); if g is not null then return g; end if;
  begin
    return public.hq_viol_list_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_viol_list: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_viol_list_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_viol_save: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_viol_save(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_viol_save_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_viol_save: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_viol_save_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_viol_delete: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_viol_delete(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_viol_delete_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_viol_delete: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_viol_delete_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_profile_update: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_profile_update(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_profile_update_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_profile_update: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_profile_update_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_profile_delete: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_profile_delete(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_profile_delete_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_profile_delete: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_profile_delete_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_event_save: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_event_save(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_event_save_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_event_save: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_event_save_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_event_delete: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_event_delete(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_event_delete_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_event_delete: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_event_delete_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_catalog_save: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_catalog_save(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_catalog_save_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_catalog_save: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_catalog_save_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_catalog_delete: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_catalog_delete(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_catalog_delete_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_catalog_delete: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_catalog_delete_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_code_create: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_code_create(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_code_create_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_code_create: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_code_create_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_code_list: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_code_list(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('read', 120, p); if g is not null then return g; end if;
  begin
    return public.hq_code_list_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_code_list: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_code_list_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_code_revoke: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_code_revoke(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_code_revoke_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_code_revoke: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_code_revoke_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_settings_set: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_settings_set(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_settings_set_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_settings_set: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_settings_set_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_log_list: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_log_list(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('read', 120, p); if g is not null then return g; end if;
  begin
    return public.hq_log_list_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_log_list: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_log_list_impl(jsonb) from public, anon, authenticated;

-- Обёртка hq_text_save: проверка входа, лимит частоты, форма данных, и любая неожиданная ошибка превращается в безликий ответ
create or replace function public.hq_text_save(p jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := hq_guard('write', 60, p); if g is not null then return g; end if;
  begin
    return public.hq_text_save_impl(p);
  exception
    when unique_violation then return hq_err('conflict','Конфликт данных. Повтори действие.');
    when others then
      raise warning 'hq error in hq_text_save: % %', sqlstate, sqlerrm;
      return hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  end;
end $$;
revoke all on function public.hq_text_save_impl(jsonb) from public, anon, authenticated;

-- Права: служебные закрыты, рабочие функции доступны только вошедшим (authenticated); anon не может ничего
revoke all on function public.hq_guard(text, int, jsonb), public.hq_bad_input(jsonb, int) from public, anon, authenticated;
revoke all on function public.hq_level(text), public.hq_err(text, text), public.hq_me(), public.hq_logw(text, text, text, jsonb), public.hq_gen_code(),
  public.hq_ok_color(text), public.hq_ok_glyph(text), public.hq_bootstrap() from public, anon, authenticated;
revoke all on function public.hq_init(jsonb), public.hq_roster(jsonb), public.hq_profile_get(jsonb), public.hq_claim(jsonb), public.hq_update_own(jsonb),
  public.hq_issue(jsonb), public.hq_promote(jsonb), public.hq_revoke(jsonb), public.hq_viol_list(jsonb), public.hq_viol_save(jsonb), public.hq_viol_delete(jsonb),
  public.hq_profile_update(jsonb), public.hq_profile_delete(jsonb), public.hq_event_save(jsonb), public.hq_event_delete(jsonb),
  public.hq_catalog_save(jsonb), public.hq_catalog_delete(jsonb), public.hq_code_create(jsonb), public.hq_code_list(jsonb), public.hq_code_revoke(jsonb),
  public.hq_settings_set(jsonb), public.hq_log_list(jsonb), public.hq_text_save(jsonb) from public, anon;
grant execute on function public.hq_init(jsonb), public.hq_roster(jsonb), public.hq_profile_get(jsonb), public.hq_claim(jsonb), public.hq_update_own(jsonb),
  public.hq_issue(jsonb), public.hq_promote(jsonb), public.hq_revoke(jsonb), public.hq_viol_list(jsonb), public.hq_viol_save(jsonb), public.hq_viol_delete(jsonb),
  public.hq_profile_update(jsonb), public.hq_profile_delete(jsonb), public.hq_event_save(jsonb), public.hq_event_delete(jsonb),
  public.hq_catalog_save(jsonb), public.hq_catalog_delete(jsonb), public.hq_code_create(jsonb), public.hq_code_list(jsonb), public.hq_code_revoke(jsonb),
  public.hq_settings_set(jsonb), public.hq_log_list(jsonb), public.hq_text_save(jsonb) to authenticated;

-- =====================================================================
-- ВСТАВЬ СЮДА: ТВОИ ДАННЫЕ (весь блок ниже выполняется вместе с файлом)
-- Замени текст «ВСТАВЬ…» в кавычках и запусти файл целиком (Run).
-- Если оставить «ВСТАВЬ…» как есть, этот шаг просто пропустится: ничего не сломается.
-- Потом можно запустить файл ещё раз с другим паролем, чтобы сменить его.
-- Не сохраняй запрос с паролем в Snippets: после запуска верни подсказки на место или закрой без сохранения.
-- =====================================================================
do $$
declare
  v_password   text := 'ВСТАВЬ_СЮДА_ПАРОЛЬ_РЕДАКТОРА_ОТ_12_СИМВОЛОВ';  -- один пароль на все сайты EVU
  v_discord_id text := 'ВСТАВЬ_СЮДА_СВОЙ_DISCORD_ID';                  -- только цифры (режим разработчика, ПКМ по себе, «Копировать ID»)
  v_name       text := 'Owner';                                        -- любое имя, будет видно в журнале
begin
  if v_password like 'ВСТАВЬ%' then
    raise notice 'ПАРОЛЬ НЕ ЗАДАН: впиши его в v_password и запусти файл ещё раз.';
  else
    perform public.evu_admin_set_password(v_password);
    raise notice 'Пароль редактора задан.';
  end if;

  if v_discord_id like 'ВСТАВЬ%' then
    raise notice 'ВЛАДЕЛЕЦ НЕ ЗАДАН: впиши Discord ID в v_discord_id и запусти файл ещё раз.';
  elsif v_discord_id !~ '^[0-9]{5,25}$' then
    raise exception 'Discord ID должен состоять только из цифр (5-25 знаков).';
  else
    insert into public.admins (discord_id, name, role) values (v_discord_id, v_name, 'owner')
    on conflict (discord_id) do update set role = 'owner', name = excluded.name;
    raise notice 'Владелец админки заявок добавлен.';
  end if;
end $$;

-- =====================================================================
-- КОД ПЕРВОГО ДИРЕКТОРА ШТАБА. Появится в результате запроса (нижняя таблица).
-- Войди на сайт штаба через Discord и введи этот код: ты станешь директором.
-- Если директор уже есть, вместо кода будет сообщение. Код действует 7 дней.
-- =====================================================================
select public.hq_bootstrap() as "КОД ДИРЕКТОРА ШТАБА";
