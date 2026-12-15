CREATE OR REPLACE FUNCTION public.hq_viol_save (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); vid uuid; rb text := left(btrim(coalesce(p->>'roblox','')), 40);
        sev int; stt text := coalesce(nullif(p->>'status',''), 'open'); ev text := btrim(coalesce(p->>'evidence_url',''));
        pid uuid; r uuid;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  vid := nullif(p->>'id','')::uuid;
  sev := coalesce(nullif(p->>'severity','')::int, 1);
  pid := nullif(p->>'profile_id','')::uuid;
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
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_viol_save"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_save"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_viol_save"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_save"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_viol_save"(jsonb) FROM PUBLIC, "anon";
