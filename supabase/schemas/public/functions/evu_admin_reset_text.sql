CREATE OR REPLACE FUNCTION public.evu_admin_reset_text (
  t text,
  s text,
  k text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
begin perform evu_assert(t); delete from evu_texts where site = s and key = k; end $function$;



REVOKE ALL ON FUNCTION "public"."evu_admin_reset_text"(text, text, text) FROM "postgres";
REVOKE ALL ON FUNCTION "public"."evu_admin_reset_text"(text, text, text) FROM PUBLIC, "anon", "authenticated", "service_role";
