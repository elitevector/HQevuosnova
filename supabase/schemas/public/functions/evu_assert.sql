CREATE OR REPLACE FUNCTION public.evu_assert (
  t text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
begin
  if t is null or not exists (select 1 from evu_sessions where token = t and expires_at > now()) then
    raise exception 'unauthorized';
  end if;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."evu_assert"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_assert"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_assert"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."evu_assert"(text) FROM PUBLIC, "anon", "authenticated";
