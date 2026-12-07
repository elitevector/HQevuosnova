CREATE OR REPLACE FUNCTION public.hq_viol_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare me public.hq_profiles := public.hq_me(); q text := lower(btrim(coalesce(p->>'q','')));
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(to_jsonb(v) order by v.created_at desc) from (
      select * from hq_violations where (nullif(p->>'status','') is null or status = p->>'status')
        and (q = '' or lower(roblox) like '%' || q || '%' or lower(rule) like '%' || q || '%')
      order by created_at desc limit 500) v), '[]'));
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_viol_list"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_list"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_viol_list"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_list"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_viol_list"(jsonb) FROM PUBLIC, "anon";
