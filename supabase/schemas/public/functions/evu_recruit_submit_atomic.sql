-- Make candidate submission atomic: the 14-day lock, application row,
-- last_application pointer and audit log commit together or all roll back.
CREATE OR REPLACE FUNCTION public.evu_recruit_submit_atomic (
  p_discord_id text,
  p_discord_name text,
  p_roblox text,
  p_answers jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_locked_until timestamptz;
  v_recruitment_open boolean;
  v_min_age integer;
  v_application_id uuid;
  v_roblox text := btrim(coalesce(p_roblox, ''));
  v_discord_name text := btrim(coalesce(p_discord_name, ''));
BEGIN
  IF coalesce(p_discord_id, '') !~ '^[0-9]{17,20}$'
     OR length(v_discord_name) < 1 OR length(v_discord_name) > 80
     OR length(v_roblox) < 3 OR length(v_roblox) > 40 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  IF p_answers IS NULL
     OR jsonb_typeof(p_answers) <> 'object'
     OR octet_length(p_answers::text) > 65536
     OR (SELECT count(*) FROM jsonb_object_keys(p_answers)) <> 20
     OR EXISTS (
       SELECT 1
       FROM jsonb_each(p_answers) AS item(key, value)
       WHERE item.key !~ '^q([1-9]|1[0-9]|20)$'
          OR jsonb_typeof(item.value) <> 'string'
          OR length(item.value #>> '{}') > 2500
     )
     OR p_answers->>'q1' IS DISTINCT FROM v_roblox
     OR p_answers->>'q2' IS DISTINCT FROM v_discord_name THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Hold a shared row lock while checking the live recruitment switch and age
  -- requirement so a concurrent settings update cannot race the submission.
  SELECT recruitment_open, min_age
  INTO v_recruitment_open, v_min_age
  FROM public.settings
  WHERE id = 1
  FOR SHARE;

  IF NOT FOUND OR NOT coalesce(v_recruitment_open, false) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'closed');
  END IF;

  IF coalesce(p_answers->>'q3', '') !~ '^[0-9]{1,2}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'min_age', 'min_age', coalesce(v_min_age, 0));
  END IF;
  IF (p_answers->>'q3')::integer < coalesce(v_min_age, 0) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'min_age', 'min_age', coalesce(v_min_age, 0));
  END IF;

  -- A lock is acquired first, but it remains in the same transaction as the
  -- application insert and audit log; any later failure rolls the lock back.
  INSERT INTO public.submission_locks (discord_id, locked_until, last_application)
  VALUES (p_discord_id, v_now + interval '14 days', NULL)
  ON CONFLICT (discord_id) DO UPDATE
    SET locked_until = EXCLUDED.locked_until,
        last_application = NULL
    WHERE public.submission_locks.locked_until <= v_now
  RETURNING locked_until INTO v_locked_until;

  IF v_locked_until IS NULL THEN
    SELECT locked_until INTO v_locked_until
    FROM public.submission_locks
    WHERE discord_id = p_discord_id;
    RETURN jsonb_build_object('ok', false, 'error', 'locked', 'locked_until', v_locked_until);
  END IF;

  INSERT INTO public.applications (
    discord_id, discord_name, roblox, answers, source
  )
  VALUES (
    p_discord_id, v_discord_name, v_roblox, p_answers, 'web'
  )
  RETURNING id INTO v_application_id;

  UPDATE public.submission_locks
  SET last_application = v_application_id
  WHERE discord_id = p_discord_id;

  INSERT INTO public.admin_log (
    admin_discord_id, admin_name, application_id, action, details
  )
  VALUES (
    p_discord_id, 'candidate', v_application_id, 'submit', '{}'::jsonb
  );

  RETURN jsonb_build_object(
    'ok', true,
    'id', v_application_id,
    'locked_until', v_locked_until
  );
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_submit_atomic(text,text,text,jsonb)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_submit_atomic(text,text,text,jsonb)
  TO service_role;
