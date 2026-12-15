-- =====================================================================
-- DEPRECATED — DO NOT EXECUTE
-- =====================================================================
-- This file was supplied as a legacy one-file setup script. It is NOT
-- compatible with the current EVU HQ schema in this branch:
--   * it uses hq_codes.code_norm instead of code_hash;
--   * it omits hq_profiles.avatar_thumb;
--   * it contains legacy evu_admin_* SECURITY DEFINER RPCs and grants them
--     to anon/authenticated;
--   * its hq_claim_impl trusts user-editable user_metadata for Discord ID;
--   * its hq_profile_get_impl uses broad to_jsonb(profile) serialization,
--     lacks the roster visibility guard and returns unbounded violations.
--
-- Running this script against an existing project can restore unsafe legacy
-- RPC grants or create a schema incompatible with the current frontend.
-- Use reviewed, ordered Supabase migrations only. Do not paste this file
-- into the Supabase SQL Editor.
--
-- This guard intentionally aborts execution before any DDL/DML can run.
DO $evu_deprecated$
BEGIN
  RAISE EXCEPTION
    'database.sql is deprecated and intentionally disabled. Use reviewed Supabase migrations for EVU HQ.';
END
$evu_deprecated$;
