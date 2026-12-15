CREATE OR REPLACE FUNCTION public.hq_code_list (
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
  select coalesce(jsonb_agg(to_jsonb(c) - 'code_hash' order by c.created_at desc), '[]'::jsonb)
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
