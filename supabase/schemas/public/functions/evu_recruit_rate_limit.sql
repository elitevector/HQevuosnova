CREATE OR REPLACE FUNCTION public.evu_recruit_rate_limit(
  p_scope text,
  p_subject_hash text,
  p_limit integer DEFAULT 120,
  p_window_seconds integer DEFAULT 60
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'private'
AS $function$
DECLARE
  v_hits integer;
  v_cleanup boolean := false;
  v_now timestamptz := clock_timestamp();
BEGIN
  IF coalesce(p_scope, '') NOT IN ('ip', 'user', 'admin')
    OR coalesce(p_subject_hash, '') !~ '^[a-f0-9]{64}$'
    OR coalesce(p_limit, 0) < 1 OR coalesce(p_limit, 0) > 1000
    OR coalesce(p_window_seconds, 0) < 1 OR coalesce(p_window_seconds, 0) > 3600 THEN
    RAISE EXCEPTION 'invalid rate limit parameters';
  END IF;

  INSERT INTO private.evu_recruit_rate_limits (
    scope, subject_hash, window_started_at, hit_count, last_seen_at
  )
  VALUES (p_scope, p_subject_hash, v_now, 1, v_now)
  ON CONFLICT (scope, subject_hash) DO UPDATE
  SET
    hit_count = CASE
      WHEN private.evu_recruit_rate_limits.window_started_at
        <= v_now - make_interval(secs => p_window_seconds)
      THEN 1
      ELSE private.evu_recruit_rate_limits.hit_count + 1
    END,
    window_started_at = CASE
      WHEN private.evu_recruit_rate_limits.window_started_at
        <= v_now - make_interval(secs => p_window_seconds)
      THEN v_now
      ELSE private.evu_recruit_rate_limits.window_started_at
    END,
    last_seen_at = v_now
  RETURNING hit_count INTO v_hits;

  -- Persistent row lock ensures cleanup runs at most once per five-minute slot,
  -- even when many Edge requests arrive during the same second.
  UPDATE private.evu_security_maintenance
  SET recruit_limits_cleanup_at = v_now
  WHERE id = true
    AND recruit_limits_cleanup_at < v_now - interval '5 minutes'
  RETURNING true INTO v_cleanup;

  IF coalesce(v_cleanup, false) THEN
    DELETE FROM private.evu_recruit_rate_limits
    WHERE (scope, subject_hash) IN (
      SELECT scope, subject_hash
      FROM private.evu_recruit_rate_limits
      WHERE last_seen_at < v_now - interval '2 days'
      ORDER BY last_seen_at
      LIMIT 200
    );
  END IF;

  RETURN v_hits <= p_limit;
END;
$function$;

REVOKE ALL ON FUNCTION public.evu_recruit_rate_limit(text, text, integer, integer)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_recruit_rate_limit(text, text, integer, integer)
  TO service_role;
