CREATE OR REPLACE FUNCTION public.evu_recruit_role_finish (
  p_application_id uuid,
  p_lease_token uuid,
  p_success boolean,
  p_error text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'private'
AS $function$
DECLARE
  v_app public.applications%ROWTYPE;
  v_job private.evu_recruit_role_jobs%ROWTYPE;
  v_now timestamptz := clock_timestamp();
  v_error text := left(btrim(coalesce(p_error, '')), 500);
BEGIN
  IF p_application_id IS NULL OR p_lease_token IS NULL OR p_success IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    DELETE FROM private.evu_recruit_role_jobs WHERE application_id = p_application_id;
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;

  SELECT * INTO v_job
  FROM private.evu_recruit_role_jobs
  WHERE application_id = p_application_id
  FOR UPDATE;

  IF NOT FOUND OR v_job.lease_token IS DISTINCT FROM p_lease_token THEN
    RETURN jsonb_build_object('ok', false, 'error', 'lease_lost');
  END IF;

  IF v_job.lease_until <= v_now THEN
    DELETE FROM private.evu_recruit_role_jobs WHERE application_id = p_application_id;
    IF v_app.status = 'accepted' AND v_app.role_status = 'pending' THEN
      UPDATE public.applications
      SET role_status = 'failed',
          role_error = 'Срок операции выдачи роли истёк. Проверь Discord и повтори попытку.'
      WHERE id = p_application_id
      RETURNING * INTO v_app;
    END IF;
    RETURN jsonb_build_object('ok', false, 'error', 'lease_expired', 'application', to_jsonb(v_app));
  END IF;

  DELETE FROM private.evu_recruit_role_jobs WHERE application_id = p_application_id;

  IF v_app.status IS DISTINCT FROM 'accepted' THEN
    UPDATE public.applications
    SET role_status = 'failed',
        role_error = 'Заявка изменила статус во время выдачи роли; требуется сверка Discord.'
    WHERE id = p_application_id
    RETURNING * INTO v_app;
    RETURN jsonb_build_object('ok', false, 'error', 'status_changed', 'application', to_jsonb(v_app));
  END IF;

  UPDATE public.applications
  SET role_status = CASE WHEN p_success THEN 'granted' ELSE 'failed' END,
      role_error = CASE WHEN p_success THEN '' ELSE v_error END
  WHERE id = p_application_id
  RETURNING * INTO v_app;

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_role_finish(uuid,uuid,boolean,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_role_finish(uuid,uuid,boolean,text)
  TO service_role;


-- Serialize the external Discord role side effect with a short database lease.
-- The Edge Function claims the row, performs the Discord request, then commits
-- the result with the same token. A crashed worker can be retried after expiry.
