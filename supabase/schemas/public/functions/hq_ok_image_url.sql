CREATE OR REPLACE FUNCTION public.hq_ok_image_url (
  u text
)
  RETURNS boolean
  LANGUAGE sql
  IMMUTABLE
  SET search_path TO 'pg_catalog'
  AS $function$
  SELECT coalesce(
    length(u) <= 500
    AND u ~* '^https://elitevector[.]github[.]io/HQevuosnova(/[A-Za-z0-9][A-Za-z0-9._-]*)+[.](png|jpe?g|webp)
    false
  ) $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_ok_image_url"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_ok_image_url"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_ok_image_url"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_ok_image_url"(text) FROM PUBLIC, "anon", "authenticated";

    AND strpos(u, '..') = 0,
    false
  ) $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_ok_image_url"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_ok_image_url"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_ok_image_url"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_ok_image_url"(text) FROM PUBLIC, "anon", "authenticated";
