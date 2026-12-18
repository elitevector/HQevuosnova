CREATE OR REPLACE FUNCTION public.evu_recruit_add_note_atomic (
  p_application_id uuid,
  p_note text,
  p_reviewer_name text,
  p_reviewer_discord_id text
)
RETURNS jsonb
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_app public.applications%ROWTYPE;
  v_note text := left(btrim(coalesce(p_note, '')), 2000);
  v_now timestamptz := clock_timestamp();
BEGIN
  IF p_application_id IS NULL OR v_note = ''
     OR length(btrim(coalesce(p_reviewer_name,''))) = 0
     OR coalesce(p_reviewer_discord_id,'') !~ '^[0-9]{17,20}
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the application row and enforce a hard history cap under concurrency.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF jsonb_typeof(v_app.notes) = 'array' AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET notes = (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
              || jsonb_build_array(jsonb_build_object(
                   'id', gen_random_uuid(), 'at', v_now,
                   'by', left(p_reviewer_name,80), 'text', v_note
                 ))
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

  INSERT INTO public.admin_log (admin_discord_id, admin_name, application_id, action, details)
  VALUES (p_reviewer_discord_id, left(p_reviewer_name,80), v_app.id, 'note', '{}'::jsonb);

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  TO service_role; THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the application row and enforce a hard history cap under concurrency.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF jsonb_typeof(v_app.notes) = 'array' AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET notes = (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
              || jsonb_build_array(jsonb_build_object(
                   'id', gen_random_uuid(), 'at', v_now,
                   'by', left(p_reviewer_name,80), 'text', v_note
                 ))
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

  INSERT INTO public.admin_log (admin_discord_id, admin_name, application_id, action, details)
  VALUES (p_reviewer_discord_id, left(p_reviewer_name,80), v_app.id, 'note', '{}'::jsonb);

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  TO service_role; THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the application row and enforce a hard history cap under concurrency.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF jsonb_typeof(v_app.notes) = 'array' AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET notes = (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
              || jsonb_build_array(jsonb_build_object(
                   'id', gen_random_uuid(), 'at', v_now,
                   'by', left(p_reviewer_name,80), 'text', v_note
                 ))
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

  INSERT INTO public.admin_log (admin_discord_id, admin_name, application_id, action, details)
  VALUES (p_reviewer_discord_id, left(p_reviewer_name,80), v_app.id, 'note', '{}'::jsonb);

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  TO service_role; THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- Lock the application row and enforce a hard history cap under concurrency.
  SELECT * INTO v_app
  FROM public.applications
  WHERE id = p_application_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;
  IF jsonb_typeof(v_app.notes) = 'array' AND jsonb_array_length(v_app.notes) >= 500 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'notes_limit');
  END IF;

  UPDATE public.applications AS a
  SET notes = (CASE WHEN jsonb_typeof(v_app.notes) = 'array' THEN v_app.notes ELSE '[]'::jsonb END)
              || jsonb_build_array(jsonb_build_object(
                   'id', gen_random_uuid(), 'at', v_now,
                   'by', left(p_reviewer_name,80), 'text', v_note
                 ))
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

  INSERT INTO public.admin_log (admin_discord_id, admin_name, application_id, action, details)
  VALUES (p_reviewer_discord_id, left(p_reviewer_name,80), v_app.id, 'note', '{}'::jsonb);

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  TO service_role;