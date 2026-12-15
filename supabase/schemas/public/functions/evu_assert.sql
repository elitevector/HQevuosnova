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


REVOKE ALL ON FUNCTION "public"."evu_assert"(text) FROM "postgres";
REVOKE ALL ON FUNCTION "public"."evu_assert"(text) FROM PUBLIC, "anon", "authenticated", "service_role";
