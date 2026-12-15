CREATE OR REPLACE FUNCTION public.hq_code_list (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare g jsonb; me public.hq_profiles := public.hq_me(); items jsonb;
begin
  if auth.uid() is null then return hq_err('unauthorized','Требуется вход.'); end if;
  g := public.hq_guard('read', 120, p);
  if g is not null then return g; end if;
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

GRANT EXECUTE ON FUNCTION "public"."hq_code_list"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_code_list"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_code_list"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_code_list"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_code_list"(jsonb) FROM PUBLIC, "anon";
