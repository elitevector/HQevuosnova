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



REVOKE ALL ON FUNCTION "public"."evu_admin_cards"(text, text) FROM "postgres";
REVOKE ALL ON FUNCTION "public"."evu_admin_cards"(text, text) FROM PUBLIC, "anon", "authenticated", "service_role";
