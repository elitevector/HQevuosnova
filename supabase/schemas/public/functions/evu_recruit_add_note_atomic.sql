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
     OR coalesce(p_reviewer_discord_id,'') !~ '^[0-9]{5,25}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad_request');
  END IF;

  -- PostgreSQL row locking serializes concurrent note appends; JSONB concatenation
  -- happens against the current row value, not a stale value read by the Edge Function.
  UPDATE public.applications AS a
  SET notes = (CASE WHEN jsonb_typeof(a.notes) = 'array' THEN a.notes ELSE '[]'::jsonb END)
              || jsonb_build_array(jsonb_build_object(
                   'id', gen_random_uuid(), 'at', v_now,
                   'by', left(p_reviewer_name,80), 'text', v_note
                 ))
  WHERE a.id = p_application_id
  RETURNING a.* INTO v_app;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not_found');
  END IF;

  INSERT INTO public.admin_log (admin_discord_id, admin_name, application_id, action, details)
  VALUES (p_reviewer_discord_id, left(p_reviewer_name,80), v_app.id, 'note', '{}'::jsonb);

  RETURN jsonb_build_object('ok', true, 'application', to_jsonb(v_app));
END
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_add_note_atomic(uuid,text,text,text)
  TO service_role;