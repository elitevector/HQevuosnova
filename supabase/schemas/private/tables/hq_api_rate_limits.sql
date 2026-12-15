CREATE TABLE private.hq_api_rate_limits (
  bucket_key text NOT NULL,
  window_start timestamp with time zone NOT NULL,
  hits integer NOT NULL DEFAULT 1,
  CONSTRAINT hq_api_rate_limits_hits_check CHECK (hits >= 1),
  CONSTRAINT hq_api_rate_limits_pkey PRIMARY KEY (bucket_key, window_start)
);

ALTER TABLE private.hq_api_rate_limits ENABLE ROW LEVEL SECURITY;

CREATE INDEX hq_api_rate_limits_window_idx
  ON private.hq_api_rate_limits USING btree (window_start);

REVOKE ALL ON TABLE private.hq_api_rate_limits FROM PUBLIC, anon, authenticated, service_role;
