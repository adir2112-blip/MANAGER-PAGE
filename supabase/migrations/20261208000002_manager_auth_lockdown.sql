-- MANAGER-PAGE security, step 2 of 3 (LOCKDOWN).
-- Apply ONLY after:
--   (a) step 1 is applied,
--   (b) the new pages (this PR) are live on GitHub Pages and a manager login was tested,
--   (c) the WhatsApp bot PR is live AND Railway env TAKINA_SERVICE_KEY is set (yuliaHoursCheck),
--   (d) the Edge Functions of this project (checklist-alerts, manager-daily-summary, emails-proxy, any other)
--       were checked to use SUPABASE_SERVICE_ROLE_KEY for table access (the two backed-up ones do).
--
-- After this, the anon key alone reads/writes NOTHING in the app tables. Every table request must carry a
-- valid session header (x-mp-session) from manager_login(); admin-only data needs the full_admin role.
-- managers.id_last4 / pin_hash are not readable by anon at all (column privileges).
--
-- Existing policies of the app tables are saved to public._mp_policy_backup and RLS state to
-- public._mp_rls_backup so the rollback can restore the exact previous state.

create table if not exists public._mp_policy_backup (
  saved_at timestamptz default now(), tablename name, policyname name, permissive text,
  roles name[], cmd text, qual text, with_check text);
create table if not exists public._mp_rls_backup (
  saved_at timestamptz default now(), tablename name, relkind "char", rls_enabled boolean, security_invoker boolean);
alter table public._mp_policy_backup enable row level security;
alter table public._mp_rls_backup    enable row level security;
revoke all on public._mp_policy_backup, public._mp_rls_backup from anon, authenticated;

do $$
declare
  app_tables text[] := array['managers','agents_roster','work_hours','whatsapp_log','special_tasks','temp_tasks',
                             'checklist_items','checklist_completions','alert_settings','manager_calls',
                             'manager_calls_history','manager_reports','shared_tasks'];
  -- any logged-in manager may read/write (same as the UI today)
  session_tables text[] := array['agents_roster','work_hours','special_tasks','temp_tasks','checklist_items',
                                 'checklist_completions','manager_calls','manager_calls_history','manager_reports',
                                 'shared_tasks'];
  r record;
  t text;
  unknown text[] := '{}';
begin
  -- 1. backup
  insert into public._mp_policy_backup(tablename, policyname, permissive, roles, cmd, qual, with_check)
  select p.tablename, p.policyname, p.permissive, p.roles, p.cmd, p.qual, p.with_check
    from pg_policies p where p.schemaname = 'public' and p.tablename = any(app_tables);
  insert into public._mp_rls_backup(tablename, relkind, rls_enabled, security_invoker)
  select c.relname, c.relkind, c.relrowsecurity,
         coalesce((select true from unnest(c.reloptions) o where o in ('security_invoker=true','security_invoker=on')), false)
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
   where n.nspname = 'public' and c.relkind in ('r','p','v') and not c.relname like '\_mp\_%';

  -- 2. drop every existing policy on the app tables (an old permissive "allow all" would defeat RLS)
  for r in select p.tablename, p.policyname from pg_policies p
            where p.schemaname = 'public' and p.tablename = any(app_tables) loop
    execute format('drop policy %I on public.%I', r.policyname, r.tablename);
  end loop;

  -- 3. RLS on every table in public; views among the app tables run with the caller's rights
  for r in select c.relname, c.relkind from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'public' and c.relkind in ('r','p','v') loop
    if r.relkind = 'v' then
      if r.relname = any(app_tables) then
        execute format('alter view public.%I set (security_invoker = true)', r.relname);
      end if;
    else
      execute format('alter table public.%I enable row level security', r.relname);
      if not (r.relname = any(app_tables)) and r.relname not like 'manager\_%' and r.relname not like '\_mp\_%' then
        unknown := unknown || r.relname::text;
      end if;
    end if;
  end loop;
  if array_length(unknown, 1) > 0 then
    raise notice 'RLS enabled (no anon policy) on tables not used by MANAGER-PAGE: %', unknown;
  end if;

  -- 4. session policies
  foreach t in array session_tables loop
    if exists (select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace
                where n.nspname = 'public' and c.relname = t and c.relkind in ('r','p')) then
      execute format(
        'create policy mp_session_all on public.%I for all to anon, authenticated '
        'using ((select public.mp_session_manager()) is not null) '
        'with check ((select public.mp_session_manager()) is not null)', t);
    end if;
  end loop;
end $$;

-- managers: any logged-in manager reads (safe columns only, see grants below); only full_admin writes
create policy mp_read on public.managers for select to anon, authenticated
  using ((select public.mp_session_manager()) is not null);
create policy mp_admin_insert on public.managers for insert to anon, authenticated
  with check ((select public.mp_has_role('full_admin')));
create policy mp_admin_update on public.managers for update to anon, authenticated
  using ((select public.mp_has_role('full_admin'))) with check ((select public.mp_has_role('full_admin')));
create policy mp_admin_delete on public.managers for delete to anon, authenticated
  using ((select public.mp_has_role('full_admin')));

-- whatsapp_log: full_admin read only; written only by Edge Functions (service role)
create policy mp_admin_read on public.whatsapp_log for select to anon, authenticated
  using ((select public.mp_has_role('full_admin')));

-- alert_settings: logged-in managers read; writes: full_admin anything, a manager his own brief_tpl,
-- training managers the training:* rows. handover:* goes through the handover_* RPCs.
create policy mp_read on public.alert_settings for select to anon, authenticated
  using ((select public.mp_session_manager()) is not null);
create policy mp_write on public.alert_settings for all to anon, authenticated
  using (
    (select public.mp_has_role('full_admin'))
    or setting_key = 'brief_tpl:' || (select public.mp_session_manager())::text
    or (setting_key like 'training:%' and (select public.mp_has_role('training'))))
  with check (
    (select public.mp_has_role('full_admin'))
    or setting_key = 'brief_tpl:' || (select public.mp_session_manager())::text
    or (setting_key like 'training:%' and (select public.mp_has_role('training'))));

-- column privileges on managers: id_last4 and pin_hash are never readable through the API
revoke select, insert, update on public.managers from anon, authenticated;
grant select (id, name, activity, phone, email, alert_threshold, alerts_disabled, alerts_disabled_until, created_at)
  on public.managers to anon, authenticated;
grant insert (name, activity, phone, email, id_last4, alert_threshold, alerts_disabled, alerts_disabled_until)
  on public.managers to anon, authenticated;
grant update (name, activity, phone, email, id_last4, alert_threshold, alerts_disabled, alerts_disabled_until)
  on public.managers to anon, authenticated;

-- TRUNCATE bypasses RLS; clients never need it
revoke truncate, references, trigger on all tables in schema public from anon, authenticated;
