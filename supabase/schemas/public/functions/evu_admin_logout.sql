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

GRANT EXECUTE ON FUNCTION "public"."evu_admin_logout"(text) TO PUBLIC, "anon", "authenticated";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_logout"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_admin_logout"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_logout"(text) TO "postgres";
