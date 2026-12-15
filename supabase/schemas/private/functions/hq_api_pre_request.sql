CREATE OR REPLACE FUNCTION private.hq_api_pre_request()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_path text := current_setting('request.path', true);
  v_method text := current_setting('request.method', true);
  v_claims jsonb := '{}'::jsonb;
  v_headers jsonb := '{}'::jsonb;
  v_role text;
  v_uid uuid;
  v_ip_text text;
  v_ip inet;
  v_ip_key text;
  v_window timestamptz := date_trunc('minute', clock_timestamp());
  v_hits integer;
  v_content_length bigint;
BEGIN
  -- Apply only to the HQ PostgREST RPC surface.
  IF coalesce(v_method, '') <> 'POST'
     OR coalesce(v_path, '') !~ '(^|/)rpc/hq_[a-z0-9_]+

  BEGIN
    v_headers := coalesce(current_setting('request.headers', true), '{}')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    v_headers := '{}'::jsonb;
  END;

  BEGIN
    v_claims := coalesce(current_setting('request.jwt.claims', true), '{}')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    v_claims := '{}'::jsonb;
  END;

  v_role := v_claims->>'role';
  IF v_role = 'service_role' THEN
    RETURN;
  END IF;

  v_uid := auth.uid();

  BEGIN
    v_content_length := nullif(v_headers->>'content-length', '')::bigint;
  EXCEPTION WHEN OTHERS THEN
    v_content_length := NULL;
  END;

  IF v_content_length IS NOT NULL AND v_content_length > 131072 THEN
    RAISE SQLSTATE 'PGRST'
      USING MESSAGE = '{"code":"request_too_large","message":"Request body exceeds 128 KB"}',
            DETAIL = '{"status":413}';
  END IF;

  -- Trust only the edge-provided Cloudflare address. Never derive the rate-limit
  -- identity from X-Forwarded-For, which may contain caller-controlled values.
  v_ip_text := nullif(btrim(v_headers->>'cf-connecting-ip'), '');

  BEGIN
    IF v_ip_text IS NOT NULL THEN
      v_ip := v_ip_text::inet;
    END IF;
  EXCEPTION WHEN OTHERS THEN
    v_ip := NULL;
  END;

  -- Per-authenticated-user ceiling: 120 HQ RPC calls per minute.
  IF v_uid IS NOT NULL THEN
    v_hits := NULL;
    INSERT INTO private.hq_api_rate_limits (bucket_key, window_start, hits)
    VALUES ('user:' || v_uid::text, v_window, 1)
    ON CONFLICT (bucket_key, window_start)
    DO UPDATE SET hits = private.hq_api_rate_limits.hits + 1
      WHERE private.hq_api_rate_limits.hits < 120
    RETURNING hits INTO v_hits;

    IF v_hits IS NULL THEN
      RAISE SQLSTATE 'PGRST'
        USING MESSAGE = '{"code":"rate_limited","message":"Too many HQ requests"}',
              DETAIL = '{"status":429}';
    END IF;
  END IF;

  -- Hashed IP buckets avoid storing raw network addresses.
  IF v_ip IS NOT NULL THEN
    v_ip_key := 'ip:' || encode(extensions.digest(v_ip::text, 'sha256'), 'hex');
    v_hits := NULL;
    INSERT INTO private.hq_api_rate_limits (bucket_key, window_start, hits)
    VALUES (v_ip_key, v_window, 1)
    ON CONFLICT (bucket_key, window_start)
    DO UPDATE SET hits = private.hq_api_rate_limits.hits + 1
      WHERE private.hq_api_rate_limits.hits < CASE WHEN v_uid IS NULL THEN 120 ELSE 900 END
    RETURNING hits INTO v_hits;

    IF v_hits IS NULL THEN
      RAISE SQLSTATE 'PGRST'
        USING MESSAGE = '{"code":"rate_limited","message":"Too many HQ requests from this network"}',
              DETAIL = '{"status":429}';
    END IF;
  END IF;

  -- Keep only recent buckets. Cleanup is sampled to avoid a DELETE per request.
  IF random() < 0.02 THEN
    DELETE FROM private.hq_api_rate_limits
    WHERE window_start < clock_timestamp() - interval '30 minutes';
  END IF;
END
$function$;

REVOKE ALL ON FUNCTION private.hq_api_pre_request()
  FROM PUBLIC, anon, authenticated, service_role, authenticator;
GRANT USAGE ON SCHEMA private TO anon, authenticated, service_role, authenticator;
GRANT EXECUTE ON FUNCTION private.hq_api_pre_request()
  TO anon, authenticated, service_role, authenticator;
 THEN
    RETURN;
  END IF;

  BEGIN
    v_headers := coalesce(current_setting('request.headers', true), '{}')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    v_headers := '{}'::jsonb;
  END;

  BEGIN
    v_claims := coalesce(current_setting('request.jwt.claims', true), '{}')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    v_claims := '{}'::jsonb;
  END;

  v_role := v_claims->>'role';
  IF v_role = 'service_role' THEN
    RETURN;
  END IF;

  v_uid := auth.uid();

  BEGIN
    v_content_length := nullif(v_headers->>'content-length', '')::bigint;
  EXCEPTION WHEN OTHERS THEN
    v_content_length := NULL;
  END;

  IF v_content_length IS NOT NULL AND v_content_length > 131072 THEN
    RAISE SQLSTATE 'PGRST'
      USING MESSAGE = '{"code":"request_too_large","message":"Request body exceeds 128 KB"}',
            DETAIL = '{"status":413}';
  END IF;

  -- Trust only the edge-provided Cloudflare address. Never derive the rate-limit
  -- identity from X-Forwarded-For, which may contain caller-controlled values.
  v_ip_text := nullif(btrim(v_headers->>'cf-connecting-ip'), '');

  BEGIN
    IF v_ip_text IS NOT NULL THEN
      v_ip := v_ip_text::inet;
    END IF;
  EXCEPTION WHEN OTHERS THEN
    v_ip := NULL;
  END;

  -- Per-authenticated-user ceiling: 120 HQ RPC calls per minute.
  IF v_uid IS NOT NULL THEN
    v_hits := NULL;
    INSERT INTO private.hq_api_rate_limits (bucket_key, window_start, hits)
    VALUES ('user:' || v_uid::text, v_window, 1)
    ON CONFLICT (bucket_key, window_start)
    DO UPDATE SET hits = private.hq_api_rate_limits.hits + 1
      WHERE private.hq_api_rate_limits.hits < 120
    RETURNING hits INTO v_hits;

    IF v_hits IS NULL THEN
      RAISE SQLSTATE 'PGRST'
        USING MESSAGE = '{"code":"rate_limited","message":"Too many HQ requests"}',
              DETAIL = '{"status":429}';
    END IF;
  END IF;

  -- Hashed IP buckets avoid storing raw network addresses.
  IF v_ip IS NOT NULL THEN
    v_ip_key := 'ip:' || encode(extensions.digest(v_ip::text, 'sha256'), 'hex');
    v_hits := NULL;
    INSERT INTO private.hq_api_rate_limits (bucket_key, window_start, hits)
    VALUES (v_ip_key, v_window, 1)
    ON CONFLICT (bucket_key, window_start)
    DO UPDATE SET hits = private.hq_api_rate_limits.hits + 1
      WHERE private.hq_api_rate_limits.hits < CASE WHEN v_uid IS NULL THEN 120 ELSE 900 END
    RETURNING hits INTO v_hits;

    IF v_hits IS NULL THEN
      RAISE SQLSTATE 'PGRST'
        USING MESSAGE = '{"code":"rate_limited","message":"Too many HQ requests from this network"}',
              DETAIL = '{"status":429}';
    END IF;
  END IF;

  -- Keep only recent buckets. Cleanup is sampled to avoid a DELETE per request.
  IF random() < 0.02 THEN
    DELETE FROM private.hq_api_rate_limits
    WHERE window_start < clock_timestamp() - interval '30 minutes';
  END IF;
END
$function$;

REVOKE ALL ON FUNCTION private.hq_api_pre_request()
  FROM PUBLIC, anon, authenticated, service_role, authenticator;
GRANT USAGE ON SCHEMA private TO anon, authenticated, service_role, authenticator;
GRANT EXECUTE ON FUNCTION private.hq_api_pre_request()
  TO anon, authenticated, service_role, authenticator;
