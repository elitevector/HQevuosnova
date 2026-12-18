CREATE TABLE private.evu_recruit_role_jobs (
  application_id uuid NOT NULL,
  lease_token uuid NOT NULL,
  lease_until timestamp with time zone NOT NULL,
  created_at timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT evu_recruit_role_jobs_pkey PRIMARY KEY (application_id),
  CONSTRAINT evu_recruit_role_jobs_application_id_fkey FOREIGN KEY (application_id)
    REFERENCES public.applications(id) ON DELETE CASCADE
);

ALTER TABLE private.evu_recruit_role_jobs ENABLE ROW LEVEL SECURITY;

CREATE INDEX evu_recruit_role_jobs_lease_until_idx
  ON private.evu_recruit_role_jobs (lease_until);

REVOKE ALL ON TABLE private.evu_recruit_role_jobs FROM PUBLIC, anon, authenticated, service_role;
