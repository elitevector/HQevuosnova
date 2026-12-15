CREATE OR REPLACE FUNCTION public.hq_profile_get (
  p jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
DECLARE
  g jsonb;
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN public.hq_err('unauthorized','Требуется вход.');
  END IF;

  -- Preserve the shared server-side read limiter and security-event guard.
  g := public.hq_guard('read', 120, p);
  IF g IS NOT NULL THEN
    RETURN g;
  END IF;

  BEGIN
    RETURN public.hq_profile_get_impl(p);
  EXCEPTION
    WHEN unique_violation THEN
      RETURN public.hq_err('conflict','Конфликт данных. Повтори действие.');
    WHEN OTHERS THEN
      RAISE WARNING 'hq error in hq_profile_get: % %', SQLSTATE, SQLERRM;
      RETURN public.hq_err('server','Внутренняя ошибка. Попробуй ещё раз или сообщи директору.');
  END;
END
$function$;

GRANT EXECUTE ON FUNCTION "public"."hq_profile_get"(jsonb) TO "authenticated";
GRANT EXECUTE ON FUNCTION "public"."hq_profile_get"(jsonb) TO "service_role";
REVOKE ALL ON FUNCTION "public"."hq_profile_get"(jsonb) FROM "postgres";
GRANT EXECUTE ON FUNCTION "public"."hq_profile_get"(jsonb) TO "postgres";
REVOKE ALL ON FUNCTION "public"."hq_profile_get"(jsonb) FROM PUBLIC, "anon";
