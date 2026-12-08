-- Retire the unused legacy password/token admin API and add durable
-- edge-wide request limits plus trusted recruitment security events.
-- This migration is prepared on branch experement only; it is not deployed here.

DO $$
DECLARE
  v_fn record;
BEGIN
  FOR v_fn IN
    SELECT p.oid::regprocedure AS signature
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND (p.proname LIKE 'evu_admin_%' OR p.proname IN ('evu_login', 'evu_assert'))
      AND p.prokind = 'f'
  LOOP
    EXECUTE format(
      'REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon, authenticated, service_role',
      v_fn.signature
    );
  END LOOP;
END;
$$;

-- The old panel is absent from the current frontend: all current pages use
-- Discord OAuth / Supabase Auth. Invalidate any leftover cleartext legacy token.
DELETE FROM public.evu_sessions;

COMMENT ON TABLE public.evu_sessions IS
  'Deprecated legacy password sessions. Public/API execution of legacy evu_* admin RPCs has been revoked.';

-- Durable shared rate limits. The edge function stores only SHA-256 subject hashes.
CREATE TABLE IF NOT EXISTS private.evu_recruit_rate_limits (
  scope text NOT NULL CHECK (scope IN ('ip', 'user', 'admin')),
  subject_hash text NOT NULL CHECK (subject_hash ~ '^[a-f0-9]{64}$'),
  window_started_at timestamptz NOT NULL DEFAULT now(),
  hit_count integer NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope, subject_hash)
);

ALTER TABLE private.evu_recruit_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE private.evu_recruit_rate_limits FROM PUBLIC, anon, authenticated, service_role;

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

  -- Opportunistic bounded cleanup: at most one caller per five-minute slot.
  IF mod(extract(epoch FROM v_now)::bigint, 300) = 0
    AND pg_try_advisory_xact_lock(781204, 90217) THEN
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

CREATE OR REPLACE FUNCTION private.record_security_event(
  p_event_type text,
  p_severity text,
  p_source text,
  p_actor_id uuid DEFAULT NULL,
  p_details jsonb DEFAULT '{}'::jsonb
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'private', 'public', 'vault', 'net', 'auth'
AS $function$
DECLARE
  v_id bigint;
  v_path text := left(coalesce(p_details->>'request_path', current_setting('request.path', true), ''), 240);
  v_url text;
  v_request_id bigint;
  v_should_send boolean := false;
  v_suppressed bigint := 0;
  v_last_sent_at timestamptz;
  v_title text;
  v_description text;
  v_body jsonb;
BEGIN
  IF p_event_type NOT IN (
    'rpc_forbidden','rpc_unauthorized','rpc_no_profile',
    'claim_bad_code','claim_locked','claim_identity_mismatch',
    'csp_violation','rpc_parse_error','security_test',
    'recruit_auth_denied','recruit_admin_denied','recruit_privilege_denied',
    'recruit_rate_limited','recruit_admin_rate_limited'
  ) THEN
    RAISE EXCEPTION 'Unsupported security event type';
  END IF;

  IF p_severity NOT IN ('low','medium','high','critical') THEN
    RAISE EXCEPTION 'Unsupported security event severity';
  END IF;

  INSERT INTO private.evu_security_events (
    event_type, severity, source, actor_id, request_path, details
  )
  VALUES (
    p_event_type,
    p_severity,
    left(coalesce(p_source, 'unknown'), 40),
    p_actor_id,
    v_path,
    CASE WHEN jsonb_typeof(p_details) = 'object' THEN p_details ELSE '{}'::jsonb END
  )
  RETURNING id INTO v_id;

  DELETE FROM private.evu_security_events
  WHERE id IN (
    SELECT id
    FROM private.evu_security_events
    WHERE created_at < now() - interval '30 days'
    ORDER BY created_at
    LIMIT 100
  );

  IF p_severity IN ('medium','high','critical') THEN
    PERFORM pg_advisory_xact_lock(hashtext('evu-security-alert:' || p_event_type));

    INSERT INTO private.evu_security_alert_throttle (event_type, last_sent_at, suppressed_count)
    VALUES (p_event_type, '-infinity', 0)
    ON CONFLICT (event_type) DO NOTHING;

    SELECT last_sent_at, suppressed_count
    INTO v_last_sent_at, v_suppressed
    FROM private.evu_security_alert_throttle
    WHERE event_type = p_event_type
    FOR UPDATE;

    IF v_last_sent_at < now() - interval '60 seconds' THEN
      v_should_send := true;
      UPDATE private.evu_security_alert_throttle
      SET last_sent_at = now(), suppressed_count = 0
      WHERE event_type = p_event_type;
    ELSE
      v_should_send := false;
      UPDATE private.evu_security_alert_throttle
      SET suppressed_count = suppressed_count + 1
      WHERE event_type = p_event_type;
    END IF;

    IF v_should_send THEN
      SELECT decrypted_secret
      INTO v_url
      FROM vault.decrypted_secrets
      WHERE name = 'evu_security_webhook_url'
      LIMIT 1;

      IF coalesce(v_url, '') ~ '^https://discord[.]com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9._-]+/?$' THEN
        v_title := CASE p_event_type
          WHEN 'rpc_forbidden' THEN 'Заблокированная попытка доступа к RPC'
          WHEN 'rpc_unauthorized' THEN 'Неавторизованный вызов RPC'
          WHEN 'rpc_no_profile' THEN 'Вызов RPC без личного дела'
          WHEN 'claim_bad_code' THEN 'Неверный код доступа'
          WHEN 'claim_locked' THEN 'Сработал лимит подбора кода'
          WHEN 'claim_identity_mismatch' THEN 'Проблема проверки Discord identity'
          WHEN 'csp_violation' THEN 'CSP заблокировала потенциально опасный скрипт'
          WHEN 'rpc_parse_error' THEN 'Подозрительная ошибка RPC / возможная SQL-инъекция'
          WHEN 'recruit_auth_denied' THEN 'Отклонён запрос без действующей авторизации'
          WHEN 'recruit_admin_denied' THEN 'Попытка доступа к панели набора без роли администратора'
          WHEN 'recruit_privilege_denied' THEN 'Попытка выполнить действие выше уровня прав'
          WHEN 'recruit_rate_limited' THEN 'Сработал лимит запросов к набору'
          WHEN 'recruit_admin_rate_limited' THEN 'Сработал лимит запросов панели набора'
          ELSE 'Тестовое событие мониторинга безопасности'
        END;

        v_description := CASE p_severity
          WHEN 'critical' THEN 'Критический сигнал безопасности'
          WHEN 'high' THEN 'Высокий приоритет'
          WHEN 'medium' THEN 'Требует проверки'
          ELSE 'Информационное событие'
        END;

        v_body := jsonb_build_object(
          'username', 'EVU Security Monitor',
          'allowed_mentions', jsonb_build_object('parse', jsonb_build_array()),
          'embeds', jsonb_build_array(jsonb_build_object(
            'title', left(v_title, 250),
            'description', v_description,
            'color', CASE p_severity WHEN 'critical' THEN 15158332 WHEN 'high' THEN 15105570 ELSE 16753920 END,
            'timestamp', now(),
            'fields', jsonb_build_array(
              jsonb_build_object('name','Событие','value',left(p_event_type,80),'inline',true),
              jsonb_build_object('name','Источник','value',left(coalesce(p_source,'unknown'),80),'inline',true),
              jsonb_build_object('name','Уровень','value',left(p_severity,20),'inline',true),
              jsonb_build_object('name','RPC / путь','value',CASE WHEN v_path='' THEN 'не определён' ELSE left(v_path,180) END,'inline',false),
              jsonb_build_object('name','ID субъекта','value',CASE WHEN p_actor_id IS NULL THEN 'не определён' ELSE left(p_actor_id::text,8) END,'inline',true),
              jsonb_build_object('name','Дополнительно','value',left(coalesce(
                p_details->>'directive', p_details->>'rpc', p_details->>'error_code',
                p_details->>'action', p_details->>'role', p_details->>'http_status',
                'Подробности ограничены для защиты данных'
              ),180),'inline',false),
              jsonb_build_object('name','Подавлено за интервал','value',v_suppressed::text,'inline',true),
              jsonb_build_object('name','ID события','value',v_id::text,'inline',true)
            )
          ))
        );

        BEGIN
          SELECT net.http_post(
            url := v_url,
            body := v_body,
            headers := jsonb_build_object('Content-Type','application/json'),
            timeout_milliseconds := 5000
          ) INTO v_request_id;

          UPDATE private.evu_security_events
          SET notification_status = 'queued',
              notification_request_id = v_request_id
          WHERE id = v_id;
        EXCEPTION WHEN OTHERS THEN
          UPDATE private.evu_security_events
          SET notification_status = 'send_error'
          WHERE id = v_id;
        END;
      END IF;
    END IF;
  END IF;

  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.evu_security_report(
  p_report jsonb,
  p_reporter_hash text DEFAULT 'unknown'
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'private', 'auth'
AS $function$
DECLARE
  v_kind text := p_report->>'kind';
  v_count integer;
  v_details jsonb;
  v_type text;
  v_severity text;
BEGIN
  IF jsonb_typeof(p_report) <> 'object' THEN
    RETURN false;
  END IF;

  IF coalesce(v_kind, '') NOT IN (
    'csp_violation','rpc_parse_error',
    'recruit_auth_denied','recruit_admin_denied','recruit_privilege_denied',
    'recruit_rate_limited','recruit_admin_rate_limited'
  ) THEN
    RETURN false;
  END IF;

  IF coalesce(p_reporter_hash,'') !~ '^[a-f0-9]{64}$' THEN
    p_reporter_hash := 'unknown';
  END IF;

  INSERT INTO private.evu_security_report_limits (
    reporter_hash, event_type, window_started_at, request_count
  )
  VALUES (p_reporter_hash, v_kind, now(), 1)
  ON CONFLICT (reporter_hash, event_type) DO UPDATE
  SET
    request_count = CASE
      WHEN private.evu_security_report_limits.window_started_at < now() - interval '1 minute' THEN 1
      ELSE private.evu_security_report_limits.request_count + 1
    END,
    window_started_at = CASE
      WHEN private.evu_security_report_limits.window_started_at < now() - interval '1 minute' THEN now()
      ELSE private.evu_security_report_limits.window_started_at
    END
  RETURNING request_count INTO v_count;

  IF v_count > 12 THEN
    RETURN false;
  END IF;

  IF v_kind = 'csp_violation' THEN
    IF coalesce(p_report->>'directive','') NOT IN (
      'script-src','script-src-elem','script-src-attr','object-src','base-uri','worker-src'
    ) THEN
      RETURN false;
    END IF;

    v_type := 'csp_violation';
    v_severity := 'medium';
    v_details := jsonb_build_object(
      'directive', left(coalesce(p_report->>'directive',''),80),
      'blocked_uri', left(coalesce(p_report->>'blocked_uri',''),240),
      'document_uri', left(coalesce(p_report->>'document_uri',''),240),
      'source_file', left(coalesce(p_report->>'source_file',''),240),
      'line_number', left(coalesce(p_report->>'line_number',''),12),
      'request_path', '/browser/securitypolicyviolation'
    );
  ELSIF v_kind = 'rpc_parse_error' THEN
    IF coalesce(p_report->>'code','') NOT IN ('22P02','42601','PGRST100','PGRST102','PGRST202')
      OR coalesce(p_report->>'rpc','') !~ '^hq_[a-z0-9_]{2,64}$'
      OR coalesce(p_report->>'status','') NOT IN ('400','404','422') THEN
      RETURN false;
    END IF;

    v_type := 'rpc_parse_error';
    v_severity := 'medium';
    v_details := jsonb_build_object(
      'rpc', left(p_report->>'rpc',80),
      'error_code', left(p_report->>'code',20),
      'http_status', left(p_report->>'status',3),
      'request_path', '/browser/rpc-error'
    );
  ELSE
    IF coalesce(p_report->>'action','') !~ '^[a-z0-9_]{1,40}$'
      OR coalesce(p_report->>'status','') NOT IN ('401','403','429')
      OR coalesce(p_report->>'role','') NOT IN ('', 'viewer', 'reviewer', 'owner') THEN
      RETURN false;
    END IF;

    v_type := v_kind;
    v_severity := CASE v_kind
      WHEN 'recruit_privilege_denied' THEN 'high'
      WHEN 'recruit_admin_rate_limited' THEN 'high'
      ELSE 'medium'
    END;
    v_details := jsonb_build_object(
      'action', left(p_report->>'action',40),
      'role', left(coalesce(p_report->>'role',''),20),
      'http_status', left(p_report->>'status',3),
      'request_path', '/functions/v1/recruit'
    );
  END IF;

  PERFORM private.record_security_event(
    v_type, v_severity,
    CASE WHEN v_kind LIKE 'recruit_%' THEN 'recruit_edge' ELSE 'browser_report' END,
    NULL, v_details
  );
  RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION private.record_security_event(text,text,text,uuid,jsonb)
  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.evu_security_report(jsonb,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_security_report(jsonb,text)
  TO service_role;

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

  -- Opportunistic bounded cleanup: at most one caller per five-minute slot.
  IF mod(extract(epoch FROM v_now)::bigint, 300) = 0
    AND pg_try_advisory_xact_lock(781204, 90217) THEN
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

CREATE OR REPLACE FUNCTION private.record_security_event(
  p_event_type text,
  p_severity text,
  p_source text,
  p_actor_id uuid DEFAULT NULL,
  p_details jsonb DEFAULT '{}'::jsonb
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'private', 'public', 'vault', 'net', 'auth'
AS $function$
DECLARE
  v_id bigint;
  v_path text := left(coalesce(p_details->>'request_path', current_setting('request.path', true), ''), 240);
  v_url text;
  v_request_id bigint;
  v_should_send boolean := false;
  v_suppressed bigint := 0;
  v_last_sent_at timestamptz;
  v_title text;
  v_description text;
  v_body jsonb;
BEGIN
  IF p_event_type NOT IN (
    'rpc_forbidden','rpc_unauthorized','rpc_no_profile',
    'claim_bad_code','claim_locked','claim_identity_mismatch',
    'csp_violation','rpc_parse_error','security_test',
    'recruit_auth_denied','recruit_admin_denied','recruit_privilege_denied',
    'recruit_rate_limited','recruit_admin_rate_limited'
  ) THEN
    RAISE EXCEPTION 'Unsupported security event type';
  END IF;

  IF p_severity NOT IN ('low','medium','high','critical') THEN
    RAISE EXCEPTION 'Unsupported security event severity';
  END IF;

  INSERT INTO private.evu_security_events (
    event_type, severity, source, actor_id, request_path, details
  )
  VALUES (
    p_event_type,
    p_severity,
    left(coalesce(p_source, 'unknown'), 40),
    p_actor_id,
    v_path,
    CASE WHEN jsonb_typeof(p_details) = 'object' THEN p_details ELSE '{}'::jsonb END
  )
  RETURNING id INTO v_id;

  DELETE FROM private.evu_security_events
  WHERE id IN (
    SELECT id
    FROM private.evu_security_events
    WHERE created_at < now() - interval '30 days'
    ORDER BY created_at
    LIMIT 100
  );

  IF p_severity IN ('medium','high','critical') THEN
    PERFORM pg_advisory_xact_lock(hashtext('evu-security-alert:' || p_event_type));

    INSERT INTO private.evu_security_alert_throttle (event_type, last_sent_at, suppressed_count)
    VALUES (p_event_type, '-infinity', 0)
    ON CONFLICT (event_type) DO NOTHING;

    SELECT last_sent_at, suppressed_count
    INTO v_last_sent_at, v_suppressed
    FROM private.evu_security_alert_throttle
    WHERE event_type = p_event_type
    FOR UPDATE;

    IF v_last_sent_at < now() - interval '60 seconds' THEN
      v_should_send := true;
      UPDATE private.evu_security_alert_throttle
      SET last_sent_at = now(), suppressed_count = 0
      WHERE event_type = p_event_type;
    ELSE
      v_should_send := false;
      UPDATE private.evu_security_alert_throttle
      SET suppressed_count = suppressed_count + 1
      WHERE event_type = p_event_type;
    END IF;

    IF v_should_send THEN
      SELECT decrypted_secret
      INTO v_url
      FROM vault.decrypted_secrets
      WHERE name = 'evu_security_webhook_url'
      LIMIT 1;

      IF coalesce(v_url, '') ~ '^https://discord[.]com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9._-]+/?$' THEN
        v_title := CASE p_event_type
          WHEN 'rpc_forbidden' THEN 'Заблокированная попытка доступа к RPC'
          WHEN 'rpc_unauthorized' THEN 'Неавторизованный вызов RPC'
          WHEN 'rpc_no_profile' THEN 'Вызов RPC без личного дела'
          WHEN 'claim_bad_code' THEN 'Неверный код доступа'
          WHEN 'claim_locked' THEN 'Сработал лимит подбора кода'
          WHEN 'claim_identity_mismatch' THEN 'Проблема проверки Discord identity'
          WHEN 'csp_violation' THEN 'CSP заблокировала потенциально опасный скрипт'
          WHEN 'rpc_parse_error' THEN 'Подозрительная ошибка RPC / возможная SQL-инъекция'
          WHEN 'recruit_auth_denied' THEN 'Отклонён запрос без действующей авторизации'
          WHEN 'recruit_admin_denied' THEN 'Попытка доступа к панели набора без роли администратора'
          WHEN 'recruit_privilege_denied' THEN 'Попытка выполнить действие выше уровня прав'
          WHEN 'recruit_rate_limited' THEN 'Сработал лимит запросов к набору'
          WHEN 'recruit_admin_rate_limited' THEN 'Сработал лимит запросов панели набора'
          ELSE 'Тестовое событие мониторинга безопасности'
        END;

        v_description := CASE p_severity
          WHEN 'critical' THEN 'Критический сигнал безопасности'
          WHEN 'high' THEN 'Высокий приоритет'
          WHEN 'medium' THEN 'Требует проверки'
          ELSE 'Информационное событие'
        END;

        v_body := jsonb_build_object(
          'username', 'EVU Security Monitor',
          'allowed_mentions', jsonb_build_object('parse', jsonb_build_array()),
          'embeds', jsonb_build_array(jsonb_build_object(
            'title', left(v_title, 250),
            'description', v_description,
            'color', CASE p_severity WHEN 'critical' THEN 15158332 WHEN 'high' THEN 15105570 ELSE 16753920 END,
            'timestamp', now(),
            'fields', jsonb_build_array(
              jsonb_build_object('name','Событие','value',left(p_event_type,80),'inline',true),
              jsonb_build_object('name','Источник','value',left(coalesce(p_source,'unknown'),80),'inline',true),
              jsonb_build_object('name','Уровень','value',left(p_severity,20),'inline',true),
              jsonb_build_object('name','RPC / путь','value',CASE WHEN v_path='' THEN 'не определён' ELSE left(v_path,180) END,'inline',false),
              jsonb_build_object('name','ID субъекта','value',CASE WHEN p_actor_id IS NULL THEN 'не определён' ELSE left(p_actor_id::text,8) END,'inline',true),
              jsonb_build_object('name','Дополнительно','value',left(coalesce(
                p_details->>'directive', p_details->>'rpc', p_details->>'error_code',
                p_details->>'action', p_details->>'role', p_details->>'http_status',
                'Подробности ограничены для защиты данных'
              ),180),'inline',false),
              jsonb_build_object('name','Подавлено за интервал','value',v_suppressed::text,'inline',true),
              jsonb_build_object('name','ID события','value',v_id::text,'inline',true)
            )
          ))
        );

        BEGIN
          SELECT net.http_post(
            url := v_url,
            body := v_body,
            headers := jsonb_build_object('Content-Type','application/json'),
            timeout_milliseconds := 5000
          ) INTO v_request_id;

          UPDATE private.evu_security_events
          SET notification_status = 'queued',
              notification_request_id = v_request_id
          WHERE id = v_id;
        EXCEPTION WHEN OTHERS THEN
          UPDATE private.evu_security_events
          SET notification_status = 'send_error'
          WHERE id = v_id;
        END;
      END IF;
    END IF;
  END IF;

  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.evu_security_report(
  p_report jsonb,
  p_reporter_hash text DEFAULT 'unknown'
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'private', 'auth'
AS $function$
DECLARE
  v_kind text := p_report->>'kind';
  v_count integer;
  v_details jsonb;
  v_type text;
  v_severity text;
BEGIN
  IF jsonb_typeof(p_report) <> 'object' THEN
    RETURN false;
  END IF;

  IF v_kind NOT IN (
    'csp_violation','rpc_parse_error',
    'recruit_auth_denied','recruit_admin_denied','recruit_privilege_denied',
    'recruit_rate_limited','recruit_admin_rate_limited'
  ) THEN
    RETURN false;
  END IF;

  IF coalesce(p_reporter_hash,'') !~ '^[a-f0-9]{64}$' THEN
    p_reporter_hash := 'unknown';
  END IF;

  INSERT INTO private.evu_security_report_limits (
    reporter_hash, event_type, window_started_at, request_count
  )
  VALUES (p_reporter_hash, v_kind, now(), 1)
  ON CONFLICT (reporter_hash, event_type) DO UPDATE
  SET
    request_count = CASE
      WHEN private.evu_security_report_limits.window_started_at < now() - interval '1 minute' THEN 1
      ELSE private.evu_security_report_limits.request_count + 1
    END,
    window_started_at = CASE
      WHEN private.evu_security_report_limits.window_started_at < now() - interval '1 minute' THEN now()
      ELSE private.evu_security_report_limits.window_started_at
    END
  RETURNING request_count INTO v_count;

  IF v_count > 12 THEN
    RETURN false;
  END IF;

  IF v_kind = 'csp_violation' THEN
    IF coalesce(p_report->>'directive','') NOT IN (
      'script-src','script-src-elem','script-src-attr','object-src','base-uri','worker-src'
    ) THEN
      RETURN false;
    END IF;

    v_type := 'csp_violation';
    v_severity := 'medium';
    v_details := jsonb_build_object(
      'directive', left(coalesce(p_report->>'directive',''),80),
      'blocked_uri', left(coalesce(p_report->>'blocked_uri',''),240),
      'document_uri', left(coalesce(p_report->>'document_uri',''),240),
      'source_file', left(coalesce(p_report->>'source_file',''),240),
      'line_number', left(coalesce(p_report->>'line_number',''),12),
      'request_path', '/browser/securitypolicyviolation'
    );
  ELSIF v_kind = 'rpc_parse_error' THEN
    IF coalesce(p_report->>'code','') NOT IN ('22P02','42601','PGRST100','PGRST102','PGRST202')
      OR coalesce(p_report->>'rpc','') !~ '^hq_[a-z0-9_]{2,64}$'
      OR coalesce(p_report->>'status','') NOT IN ('400','404','422') THEN
      RETURN false;
    END IF;

    v_type := 'rpc_parse_error';
    v_severity := 'medium';
    v_details := jsonb_build_object(
      'rpc', left(p_report->>'rpc',80),
      'error_code', left(p_report->>'code',20),
      'http_status', left(p_report->>'status',3),
      'request_path', '/browser/rpc-error'
    );
  ELSE
    IF coalesce(p_report->>'action','') !~ '^[a-z0-9_]{1,40}$'
      OR coalesce(p_report->>'status','') NOT IN ('401','403','429')
      OR coalesce(p_report->>'role','') NOT IN ('', 'viewer', 'reviewer', 'owner') THEN
      RETURN false;
    END IF;

    v_type := v_kind;
    v_severity := CASE v_kind
      WHEN 'recruit_privilege_denied' THEN 'high'
      WHEN 'recruit_admin_rate_limited' THEN 'high'
      ELSE 'medium'
    END;
    v_details := jsonb_build_object(
      'action', left(p_report->>'action',40),
      'role', left(coalesce(p_report->>'role',''),20),
      'http_status', left(p_report->>'status',3),
      'request_path', '/functions/v1/recruit'
    );
  END IF;

  PERFORM private.record_security_event(
    v_type, v_severity,
    CASE WHEN v_kind LIKE 'recruit_%' THEN 'recruit_edge' ELSE 'browser_report' END,
    NULL, v_details
  );
  RETURN true;
END;
$function$;

REVOKE ALL ON FUNCTION private.record_security_event(text,text,text,uuid,jsonb)
  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.evu_security_report(jsonb,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.evu_security_report(jsonb,text)
  TO service_role;
