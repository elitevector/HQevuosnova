CREATE OR REPLACE FUNCTION public.evu_recruit_set_status_atomic (
  p_application_id uuid,
  p_expected_status text,
  p_status text,
  p_note text,
  p_reviewer_name text,
  p_reviewer_discord_id text,
  p_reviewed_at timestamptz
)
RETURNS jsonb
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_app public.applications%ROWTYPE;
  v_note text := left(btrim(coalesce(p_note, '')), 2000);
  v_now timestamptz := coalesce(p_reviewed_at, clock_timestamp());
BEGIN
  IF p_status IS NULL OR p_status NOT IN ('new','review','accepted','rejected','info') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_status');
  END IF;
  IF p_expected_status IS NULL OR p_expected_status NOT IN ('new','review','accepted','rejected','info') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_expected_status');
  END IF;
  IF p_application_id IS NULL OR length(btrim(coalesce(p_reviewer_name,''))) = 0
     OR coalesce(p_reviewer_discord_id,'') !~ '^[0-9]{5,25}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- The status comparison is optimistic concurrency control: only the first
  -- administrator reviewing this snapshot can commit the status transition.
  UPDATE public.applications AS a
  SET status = p_status,
      notes = CASE
        WHEN v_note = '' THEN coalesce(a.notes, '[]'::jsonb)
        ELSE (CASE WHEN jsonb_typeof(a.notes) = 'array' THEN a.notes ELSE '[]'::jsonb END)
             || jsonb_build_array(jsonb_build_object(
                  'id', gen_random_uuid(), 'at', v_now,
                  'by', left(p_reviewer_name,80), 'text', v_note
                ))
      END,
      reviewed_by = left(p_reviewer_name,80),
      reviewed_at = v_now
  WHERE a.id = p_application_id
    AND a.status = p_expected_status
  RETURNING a.* INTO v_app;

  IF NOT FOUND THEN
    IF EXISTS (SELECT 1 FROM public.applications WHERE id = p_application_id) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'conflict');
    END IF;
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;

  -- Status change, optional note append and audit log are one transaction.
  INSERT INTO public.admin_log (admin_discord_id, admin_name, application_id, action, details)
  VALUES (p_reviewer_discord_id, left(p_reviewer_name,80), v_app.id, 'status',
          jsonb_build_object('from', p_expected_status, 'to', p_status, 'note', v_note));

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_set_status_atomic(uuid,text,text,text,text,text,timestamptz)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_set_status_atomic(uuid,text,text,text,text,text,timestamptz)
  TO service_role;