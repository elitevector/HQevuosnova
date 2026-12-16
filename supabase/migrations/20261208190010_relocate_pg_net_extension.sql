-- WITHDRAWN — intentionally a no-op.
--
-- Do not drop/recreate or relocate pg_net from this migration.
-- Production has the pg_net extension registered in public, with its HTTP
-- routines in the managed net schema. Security notifications currently call
-- net.http_post(). A relocation needs a separately verified plan for the
-- Supabase-managed grant event trigger, extension-owned objects, active queue,
-- response archive, and every runtime reference.
--
-- This migration was not included in the previous BEGIN/ROLLBACK validation.
-- Keep the migration version as a no-op so an accidental db push cannot
-- perform an unvalidated DROP EXTENSION / CREATE EXTENSION sequence.
DO $withdrawn$
BEGIN
  RAISE NOTICE 'pg_net relocation is withdrawn; no database objects were changed';
END;
$withdrawn$;
