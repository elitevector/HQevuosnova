CREATE OR REPLACE FUNCTION public.hq_viol_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); q text := lower(btrim(coalesce(p->>'q',''))); st text := nullif(p->>'status','');
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('read', 120, p);
  if g is not null then return g; end if;
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  if length(q) > 80 then return hq_err('bad_request','Поисковый запрос слишком длинный (максимум 80 символов).'); end if;
  if st is not null and st not in ('open','appealed','resolved') then return hq_err('bad_request','Неизвестный статус.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', v.id, 'roblox', v.roblox, 'profile_id', v.profile_id,
      'rule', v.rule, 'description', v.description, 'severity', v.severity,
      'status', v.status, 'evidence_url', v.evidence_url,
      'created_by_name', v.created_by_name, 'created_at', v.created_at,
      'resolved_at', v.resolved_at, 'resolved_by_name', v.resolved_by_name
    ) order by v.created_at desc) from (
      select * from hq_violations where (st is null or status = st)
        and (q = '' or position(q in lower(roblox)) > 0 or position(q in lower(rule)) > 0)
      order by created_at desc limit 500) v), '[]'));
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_viol_list"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_list"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_viol_list"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_list"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_viol_list"(jsonb) FROM PUBLIC, "anon";
