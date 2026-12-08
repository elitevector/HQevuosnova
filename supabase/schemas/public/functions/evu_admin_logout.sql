CREATE OR REPLACE FUNCTION public.evu_admin_logout (
  t text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'pg_catalog'
  AS $function$
begin
  perform public.evu_assert(t);
  delete from public.evu_sessions where token = t;
end $function$;



REVOKE ALL ON FUNCTION "public"."evu_admin_logout"(text) FROM "postgres";
REVOKE ALL ON FUNCTION "public"."evu_admin_logout"(text) FROM PUBLIC, "anon", "authenticated", "service_role";
