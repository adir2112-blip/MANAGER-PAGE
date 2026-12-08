-- ROLLBACK of step 2 (lockdown). Restores the exact pre-lockdown access:
-- previous RLS on/off per table, previous policies, previous view options, full column access on managers.
-- Safe to run more than once. Step 1 objects stay (they are harmless).

do $$
declare
  r record;
  app_tables text[] := array['managers','agents_roster','work_hours','whatsapp_log','special_tasks','temp_tasks',
                             'checklist_items','checklist_completions','alert_settings','manager_calls',
                             'manager_calls_history','manager_reports','shared_tasks'];
  snap timestamptz := (select max(saved_at) from public._mp_rls_backup);
  psnap timestamptz := (select max(saved_at) from public._mp_policy_backup);
begin
  -- drop the policies created by step 2
  for r in select p.tablename, p.policyname from pg_policies p
            where p.schemaname = 'public' and p.tablename = any(app_tables)
              and p.policyname in ('mp_session_all','mp_read','mp_write','mp_admin_insert','mp_admin_update',
                                   'mp_admin_delete','mp_admin_read') loop
    execute format('drop policy %I on public.%I', r.policyname, r.tablename);
  end loop;

  -- restore saved policies (only those from the latest snapshot that no longer exist)
  for r in select * from public._mp_policy_backup b
            where b.saved_at = psnap
              and not exists (select 1 from pg_policies p where p.schemaname = 'public'
                                and p.tablename = b.tablename and p.policyname = b.policyname) loop
    execute format('create policy %I on public.%I as %s for %s to %s%s%s',
      r.policyname, r.tablename, r.permissive, r.cmd,
      (select string_agg(quote_ident(x), ', ') from unnest(r.roles) x),
      case when r.qual is not null then ' using (' || r.qual || ')' else '' end,
      case when r.with_check is not null then ' with check (' || r.with_check || ')' else '' end);
  end loop;

  -- restore RLS state / view option
  for r in select * from public._mp_rls_backup b where b.saved_at = snap loop
    if r.relkind = 'v' then
      execute format('alter view public.%I set (security_invoker = %s)', r.tablename, r.security_invoker);
    elsif r.rls_enabled then
      execute format('alter table public.%I enable row level security', r.tablename);
    else
      execute format('alter table public.%I disable row level security', r.tablename);
    end if;
  end loop;
end $$;

-- column privileges back to table-level (as before)
grant select, insert, update on public.managers to anon, authenticated;
-- (truncate/references/trigger stay revoked: no page ever used them)
-- keep the step-1 internal tables closed
revoke all on public.manager_roles, public.manager_sessions, public.manager_login_attempts,
              public._mp_policy_backup, public._mp_rls_backup from anon, authenticated;
