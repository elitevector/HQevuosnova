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
     OR coalesce(p_reviewer_discord_id,'') !~ '^[0-9]{17,20}
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the row so concurrent status changes and note appends serialize.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF v_app.status IS DISTINCT FROM p_expected_status THEN
    RETURN jsonb_build_object('ok', false, 'error', 'conflict');
  END IF;
  IF v_note <> '' AND jsonb_typeof(v_app.notes) = 'array'
     AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET status = p_status,
      notes = CASE
        WHEN v_note = '' THEN
          CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END
        ELSE (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
             || jsonb_build_array(jsonb_build_object(
                  'id', gen_random_uuid(), 'at', v_now,
                  'by', left(p_reviewer_name,80), 'text', v_note
                ))
      END,
      reviewed_by = left(p_reviewer_name,80),
      reviewed_at = v_now
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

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
  TO service_role; THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the row so concurrent status changes and note appends serialize.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF v_app.status IS DISTINCT FROM p_expected_status THEN
    RETURN jsonb_build_object('ok', false, 'error', 'conflict');
  END IF;
  IF v_note <> '' AND jsonb_typeof(v_app.notes) = 'array'
     AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET status = p_status,
      notes = CASE
        WHEN v_note = '' THEN
          CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END
        ELSE (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
             || jsonb_build_array(jsonb_build_object(
                  'id', gen_random_uuid(), 'at', v_now,
                  'by', left(p_reviewer_name,80), 'text', v_note
                ))
      END,
      reviewed_by = left(p_reviewer_name,80),
      reviewed_at = v_now
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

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
  TO service_role; THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the row so concurrent status changes and note appends serialize.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF v_app.status IS DISTINCT FROM p_expected_status THEN
    RETURN jsonb_build_object('ok', false, 'error', 'conflict');
  END IF;
  IF v_note <> '' AND jsonb_typeof(v_app.notes) = 'array'
     AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET status = p_status,
      notes = CASE
        WHEN v_note = '' THEN
          CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END
        ELSE (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
             || jsonb_build_array(jsonb_build_object(
                  'id', gen_random_uuid(), 'at', v_now,
                  'by', left(p_reviewer_name,80), 'text', v_note
                ))
      END,
      reviewed_by = left(p_reviewer_name,80),
      reviewed_at = v_now
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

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
  TO service_role; THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the row so concurrent status changes and note appends serialize.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF v_app.status IS DISTINCT FROM p_expected_status THEN
    RETURN jsonb_build_object('ok', false, 'error', 'conflict');
  END IF;
  IF v_note <> '' AND jsonb_typeof(v_app.notes) = 'array'
     AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET status = p_status,
      notes = CASE
        WHEN v_note = '' THEN
          CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END
        ELSE (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
             || jsonb_build_array(jsonb_build_object(
                  'id', gen_random_uuid(), 'at', v_now,
                  'by', left(p_reviewer_name,80), 'text', v_note
                ))
      END,
      reviewed_by = left(p_reviewer_name,80),
      reviewed_at = v_now
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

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