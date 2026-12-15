CREATE OR REPLACE FUNCTION public.evu_admin_save_text (
  t text,
  s text,
  k text,
  v text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
begin
  perform evu_assert(t);
  if length(coalesce(v,'')) > 5000 or length(coalesce(k,'')) > 100 then raise exception 'too_long'; end if;
  insert into evu_texts(site, key, value) values (s, k, coalesce(v,''))
  on conflict (site, key) do update set value = excluded.value, updated_at = now();
end $function$;



REVOKE ALL ON FUNCTION "public"."evu_admin_save_text"(text, text, text, text) FROM "postgres";
REVOKE ALL ON FUNCTION "public"."evu_admin_save_text"(text, text, text, text) FROM PUBLIC, "anon", "authenticated", "service_role";
