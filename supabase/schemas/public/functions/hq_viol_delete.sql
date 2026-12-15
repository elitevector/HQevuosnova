CREATE OR REPLACE FUNCTION public.hq_viol_delete (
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
  g := public.hq_guard('write', 60, p);
  if g is not null then return g; end if;
  if me.id is null or me.role not in ('admin','director') then return hq_err('forbidden','Раздел для админов и директора.'); end if;
  delete from hq_violations where id = nullif(p->>'id','')::uuid;
  perform hq_logw(me.name, 'violation_delete', coalesce(p->>'id',''));
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_viol_delete"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_delete"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_viol_delete"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_viol_delete"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_viol_delete"(jsonb) FROM PUBLIC, "anon";
