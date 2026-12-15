CREATE OR REPLACE FUNCTION public.hq_bad_input (
  o jsonb,
  d integer DEFAULT 0
)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  k text;
  v jsonb;
  t text;
  s text;
  uu text := '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
BEGIN
  IF o IS NULL THEN RETURN false; END IF;
  IF jsonb_typeof(o) <> 'object' THEN RETURN true; END IF;
  FOR k, v IN SELECT key, value FROM jsonb_each(o) LOOP
    t := jsonb_typeof(v);
    IF t = 'null' THEN CONTINUE; END IF;
    s := v #>> '{}';
    IF k = 'id' OR k ~ '_id$' THEN
      IF t <> 'string' OR (s <> '' AND s !~* uu) THEN RETURN true; END IF;
    ELSIF k = 'medal_ids' THEN
      IF t <> 'array' THEN RETURN true; END IF;
      IF EXISTS (
        SELECT 1 FROM jsonb_array_elements_text(v) x WHERE x !~* uu
      ) THEN RETURN true; END IF;
    ELSIF k IN ('count','days','sort','severity','tier','limit','max_uses','expires_days') THEN
      IF t NOT IN ('number','string') OR (s <> '' AND s !~ '^-?[0-9]{1,9}$') THEN RETURN true; END IF;
    ELSIF k IN ('joined_at','issued_at','expires_at') THEN
      IF t <> 'string' OR (s <> '' AND s !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}([T ][0-9:.+Z-]{1,30})?$') THEN RETURN true; END IF;
    ELSIF k IN ('lock_name','revoke','delete','all','reset','visible','revoked','allow_upload','allow_url','roster_for_members') THEN
      IF t <> 'boolean' AND NOT (t = 'string' AND s IN ('true','false')) THEN RETURN true; END IF;
    ELSIF t = 'object' AND k IN ('row','patch','event') THEN
      IF d >= 1 THEN RETURN true; END IF;
      IF public.hq_bad_input(v, d + 1) THEN RETURN true; END IF;
    END IF;
  END LOOP;
  RETURN false;
END
$function$;

GRANT EXECUTE ON FUNCTION "public"."hq_bad_input"(jsonb, integer) TO "service_role";
REVOKE ALL ON FUNCTION "public"."hq_bad_input"(jsonb, integer) FROM "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_bad_input"(jsonb, integer) TO "postgres";
REVOKE ALL ON FUNCTION "public"."hq_bad_input"(jsonb, integer) FROM PUBLIC, "anon", "authenticated";
