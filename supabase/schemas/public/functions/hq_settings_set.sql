CREATE OR REPLACE FUNCTION public.hq_settings_set (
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
  if me.id is null or me.role <> 'director' then return hq_err('forbidden','Только директор.'); end if;
  update hq_settings set
    allow_upload = case when p ? 'allow_upload' then coalesce((p->>'allow_upload')::boolean, allow_upload) else allow_upload end,
    allow_url = case when p ? 'allow_url' then coalesce((p->>'allow_url')::boolean, allow_url) else allow_url end,
    roster_for_members = case when p ? 'roster_for_members' then coalesce((p->>'roster_for_members')::boolean, roster_for_members) else roster_for_members end
  where id = 1;
  perform hq_logw(me.name, 'settings', '', p);
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_settings_set"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_settings_set"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_settings_set"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_settings_set"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_settings_set"(jsonb) FROM PUBLIC, "anon";
