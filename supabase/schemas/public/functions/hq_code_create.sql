CREATE OR REPLACE FUNCTION public.hq_code_create (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); n int; i int; c text; rk uuid;
        rl text := coalesce(nullif(p->>'role',''), 'cadet'); un text := left(btrim(coalesce(p->>'unit','')), 40); nrn text := left(btrim(coalesce(p->>'new_rank_name','')), 60);
        meds uuid[]; ex timestamptz; mx int; out jsonb := '[]'::jsonb; pid uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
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

GRANT EXECUTE ON FUNCTION "public"."hq_code_create"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_code_create"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_code_create"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_code_create"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_code_create"(jsonb) FROM PUBLIC, "anon";
