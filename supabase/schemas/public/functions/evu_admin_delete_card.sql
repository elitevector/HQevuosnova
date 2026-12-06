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

GRANT EXECUTE ON FUNCTION "public"."evu_admin_delete_card"(text, uuid) TO PUBLIC, "anon", "authenticated";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_delete_card"(text, uuid) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_admin_delete_card"(text, uuid) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_delete_card"(text, uuid) TO "postgres";
