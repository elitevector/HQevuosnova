-- EVU RPC hardening: validate the bearer session on logout and keep the
-- event-trigger implementation out of the exposed PostgREST RPC surface.

CREATE OR REPLACE FUNCTION public.evu_admin_logout(t text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog'
AS $function$
BEGIN
  PERFORM public.evu_assert(t);
  DELETE FROM public.evu_sessions
  WHERE token = t;
END;
$function$;

-- Event-trigger functions are invoked by the registered database event
-- trigger, not as application RPCs. Remove inherited/public API execution.
REVOKE EXECUTE ON FUNCTION public.rls_auto_enable()
FROM PUBLIC, anon, authenticated;
