CREATE OR REPLACE FUNCTION public.hq_guard (
  b_name text,
  lim integer,
  p jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  w timestamptz := to_timestamp(floor(extract(epoch from now()) / 60) * 60);
  c integer;
BEGIN
  IF b_name IS NULL OR b_name NOT IN ('read','write','claim') OR lim IS NULL OR lim < 1 OR lim > 120 THEN
    RETURN public.hq_err('bad_request','Некорректная операция.');
  END IF;
  IF p IS NOT NULL AND octet_length(p::text) > 120000 THEN
    RETURN public.hq_err('too_large','Слишком большой запрос.');
  END IF;
  INSERT INTO public.hq_rl (user_id, bucket, win, n)
  VALUES (auth.uid(), b_name, w, 1)
  ON CONFLICT (user_id, bucket, win)
  DO UPDATE SET n = public.hq_rl.n + 1
  RETURNING n INTO c;
  IF random() < 0.02 THEN
    DELETE FROM public.hq_rl WHERE win < now() - interval '2 hours';
  END IF;
  IF c > lim THEN
    RETURN public.hq_err('rate_limited','Слишком много запросов. Подожди минуту и повтори.');
  END IF;
  IF public.hq_bad_input(p) THEN
    RETURN public.hq_err('bad_request','Некорректные данные запроса.');
  END IF;
  RETURN NULL;
END
$function$;

REVOKE ALL ON FUNCTION "public"."hq_guard"(text, integer, jsonb)
  FROM PUBLIC, "anon", "authenticated", "service_role";
GRANT EXECUTE ON FUNCTION "public"."hq_guard"(text, integer, jsonb) TO "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_guard"(text, integer, jsonb) TO "service_role";
