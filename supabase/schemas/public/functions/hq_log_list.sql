CREATE OR REPLACE FUNCTION public.hq_log_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me();
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('read', 120, p);
  if g is not null then return g; end if;
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  return jsonb_build_object('ok', true, 'items', coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', l.id, 'at', l.at, 'actor', l.actor, 'action', l.action,
      'target', regexp_replace(coalesce(l.target,''), 'EVU-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}', 'EVU invitation code [redacted]', 'gi')
    ) order by l.at desc)
    from (select * from hq_log order by at desc limit least(500, greatest(1, coalesce(nullif(p->>'limit','')::int, 200)))) l
  ), '[]'));
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_log_list"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_log_list"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_log_list"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_log_list"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_log_list"(jsonb) FROM PUBLIC, "anon";
