CREATE OR REPLACE FUNCTION public.evu_admin_delete_card (
  t text,
  i uuid
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
begin perform evu_assert(t); delete from evu_cards where id = i; end $function$;



REVOKE ALL ON FUNCTION "public"."evu_admin_delete_card"(text, uuid) FROM "postgres";
REVOKE ALL ON FUNCTION "public"."evu_admin_delete_card"(text, uuid) FROM PUBLIC, "anon", "authenticated", "service_role";
