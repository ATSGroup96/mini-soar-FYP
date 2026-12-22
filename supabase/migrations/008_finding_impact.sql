-- =============================================================================
-- Mini-SOAR migration 008: "what an attacker can do".
--
-- Every finding gets one short, plain line (intel/impact.py), shown on the
-- dashboard and in the report next to the long official CVE text.
--
-- Safe to run more than once. supabase/schema.sql contains it too. Until it is
-- run, the engine still saves every finding, only without this line.
-- =============================================================================
alter table public.vulnerabilities add column if not exists impact text;
