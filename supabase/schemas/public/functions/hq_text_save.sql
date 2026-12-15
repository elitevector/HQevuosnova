CREATE OR REPLACE FUNCTION public.hq_text_save (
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
  if length(coalesce(p->>'key','')) not between 1 and 100 or length(coalesce(p->>'value','')) > 5000 then return hq_err('bad_request','Слишком длинный текст.'); end if;
  if coalesce((p->>'reset')::boolean, false) then delete from evu_texts where site = 'hq' and key = p->>'key';
  else insert into evu_texts (site, key, value) values ('hq', p->>'key', coalesce(p->>'value',''))
       on conflict (site, key) do update set value = excluded.value, updated_at = now(); end if;
  return jsonb_build_object('ok', true);
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_text_save"(jsonb) TO "authenticated";

GRANT EXECUTE ON FUNCTION "public"."hq_text_save"(jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_text_save"(jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_text_save"(jsonb) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_text_save"(jsonb) FROM PUBLIC, "anon";
