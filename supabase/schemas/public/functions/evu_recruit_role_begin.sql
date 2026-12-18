CREATE OR REPLACE FUNCTION public.evu_recruit_role_begin (
  p_application_id uuid,
  p_lease_token uuid
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'private'
AS $function$
DECLARE
  v_app public.applications%ROWTYPE;
  v_now timestamptz := clock_timestamp();
BEGIN
  IF p_application_id IS NULL OR p_lease_token IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF v_app.status IS DISTINCT FROM 'accepted' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_state');
  END IF;

  DELETE FROM private.evu_recruit_role_jobs
  WHERE application_id = p_application_id AND lease_until <= v_now;

  IF EXISTS (
    SELECT 1 FROM private.evu_recruit_role_jobs
    WHERE application_id = p_application_id AND lease_until > v_now
  ) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'busy');
  END IF;

  INSERT INTO private.evu_recruit_role_jobs (application_id, lease_token, lease_until, created_at)
  VALUES (p_application_id, p_lease_token, v_now + interval '90 seconds', v_now);

  UPDATE public.applications
  SET role_status = 'pending', role_error = ''
  WHERE id = p_application_id
  RETURNING * INTO v_app;

  RETURN jsonb_build_object('ok', true, 'lease_until', v_now + interval '90 seconds', 'application_id', v_app.id);
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_role_begin(uuid,uuid)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_role_begin(uuid,uuid)
  TO service_role;
