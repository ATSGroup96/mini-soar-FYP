-- =============================================================================
-- Mini-SOAR migration 007 (v15): MAC-address change detection.
--
-- The engine now records "mac_changed" in asset_changes when a known IP
-- answers with a different MAC address (spoofed or replaced device). The old
-- check constraint only allowed four kinds, so that insert was refused.
--
-- Safe to run more than once. Until it is run, the engine still alerts on a
-- MAC change (notification + audit); only the row in asset_changes is skipped.
-- =============================================================================
alter table public.asset_changes drop constraint if exists asset_changes_kind_check;
alter table public.asset_changes add constraint asset_changes_kind_check
  check (kind in ('new_asset','port_opened','port_closed','version_changed','mac_changed'));
