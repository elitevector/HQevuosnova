CREATE OR REPLACE FUNCTION public.evu_admin_cards (
  t text,
  s text
)
  RETURNS SETOF public.evu_cards
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
begin
  perform evu_assert(t);
  return query select * from evu_cards where site = s order by sort, created_at;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."evu_admin_cards"(text, text) TO PUBLIC, "anon", "authenticated";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_cards"(text, text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_admin_cards"(text, text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_cards"(text, text) TO "postgres";
