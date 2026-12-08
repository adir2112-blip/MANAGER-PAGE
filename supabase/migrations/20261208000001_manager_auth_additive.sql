-- MANAGER-PAGE security, step 1 of 3 (ADDITIVE ONLY - nothing that exists today stops working).
-- Project: mxgqhzjhiepjchhofclc
--
-- Adds:
--   * managers.pin_hash (bcrypt of id_last4, kept in sync by trigger; PIN change logs that manager out)
--   * manager_roles      - server-side roles (full_admin / summary / calls / training)
--   * manager_sessions   - opaque session tokens (only sha256 of the token is stored), 12h sliding expiry
--   * manager_login_attempts - throttling + audit of logins
--   * RPCs: manager_list, manager_login, manager_session, manager_logout, manager_check_pin
--   * helpers used by RLS in step 2: mp_session_manager(), mp_has_role()
--   * public read-only aggregates for wall screens: public_hours_by_activity, public_manager_calls,
--     public_checklist_status (no ID numbers, phones, PINs or per-agent data)
--   * handover.html RPCs (page stays without login, owner decision 3.11): handover_state,
--     handover_save, handover_delete, handover_tasks - limited to 'handover:%' keys and the 2 fixed managers.
--
-- The client sends the session token in the request header  x-mp-session: <token>
-- (CORS on the project already allows it). RLS in step 2 reads it via request.headers.

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------- tables
alter table public.managers add column if not exists pin_hash text;

create table if not exists public.manager_roles (
  manager_id uuid not null references public.managers(id) on delete cascade,
  role       text not null check (role in ('full_admin','summary','calls','training')),
  primary key (manager_id, role)
);

create table if not exists public.manager_sessions (
  token_hash  text primary key,                -- sha256 hex of the token; the token itself is never stored
  manager_id  uuid not null references public.managers(id) on delete cascade,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  last_seen   timestamptz not null default now()
);
create index if not exists manager_sessions_manager_idx on public.manager_sessions(manager_id);

create table if not exists public.manager_login_attempts (
  id          bigserial primary key,
  manager_id  uuid,
  ip          text,
  ok          boolean not null,
  source      text,
  at          timestamptz not null default now()
);
create index if not exists manager_login_attempts_ip_idx  on public.manager_login_attempts(ip, at);
create index if not exists manager_login_attempts_mgr_idx on public.manager_login_attempts(manager_id, at);

-- internal tables: no client access at all
alter table public.manager_roles          enable row level security;
alter table public.manager_sessions       enable row level security;
alter table public.manager_login_attempts enable row level security;
revoke all on public.manager_roles, public.manager_sessions, public.manager_login_attempts from anon, authenticated;
revoke all on sequence public.manager_login_attempts_id_seq from anon, authenticated;

-- roles = the same ids that are hard-coded in attendance.html today
insert into public.manager_roles(manager_id, role)
select m.id, r.role
from (values
  ('56daa3b1-6094-4353-9a6f-84a6a6fb04c0'::uuid, 'full_admin'),
  ('56daa3b1-6094-4353-9a6f-84a6a6fb04c0'::uuid, 'summary'),
  ('78f9b04f-7e3c-4110-8516-5a78119d05fa'::uuid, 'summary'),
  ('88772836-0633-4ef1-a049-82a48b10f16d'::uuid, 'summary'),
  ('bcc9f7b4-9c73-4b16-ba68-7c36d29bd09d'::uuid, 'summary'),
  ('78f9b04f-7e3c-4110-8516-5a78119d05fa'::uuid, 'calls'),
  ('88772836-0633-4ef1-a049-82a48b10f16d'::uuid, 'calls'),
  ('56daa3b1-6094-4353-9a6f-84a6a6fb04c0'::uuid, 'training'),
  ('78f9b04f-7e3c-4110-8516-5a78119d05fa'::uuid, 'training'),
  ('88772836-0633-4ef1-a049-82a48b10f16d'::uuid, 'training')
) as r(id, role)
join public.managers m on m.id = r.id
on conflict do nothing;

-- ---------------------------------------------------------------- PIN hash trigger
create or replace function public.mp_managers_pin_trg()
returns trigger language plpgsql security definer
set search_path = public, extensions
as $$
begin
  if new.id_last4 is not null and new.id_last4 <> ''
     and (tg_op = 'INSERT' or new.id_last4 is distinct from old.id_last4) then
    new.pin_hash := extensions.crypt(new.id_last4, extensions.gen_salt('bf', 8));
    if tg_op = 'UPDATE' then
      -- PIN changed -> every open session of this manager ends (same as the old "revalidate" logic)
      delete from public.manager_sessions where manager_id = new.id;
    end if;
  end if;
  return new;
end $$;

drop trigger if exists mp_managers_pin on public.managers;
create trigger mp_managers_pin
  before insert or update of id_last4 on public.managers
  for each row execute function public.mp_managers_pin_trg();

-- backfill (does not touch id_last4, so the trigger does not fire)
update public.managers
   set pin_hash = extensions.crypt(id_last4, extensions.gen_salt('bf', 8))
 where id_last4 is not null and id_last4 <> '' and pin_hash is null;

-- ---------------------------------------------------------------- helpers
create or replace function public.mp_request_header(p_name text)
returns text language sql stable
as $$
  select nullif(current_setting('request.headers', true), '')::json ->> lower(p_name)
$$;

create or replace function public.mp_client_ip()
returns text language sql stable
as $$
  select coalesce(public.mp_request_header('cf-connecting-ip'),
                  nullif(trim(split_part(coalesce(public.mp_request_header('x-forwarded-for'), ''), ',', 1)), ''),
                  'unknown')
$$;

-- manager id of the current request's session (header x-mp-session), or null
create or replace function public.mp_session_manager()
returns uuid language sql stable security definer
set search_path = public, extensions
as $$
  select s.manager_id
    from public.manager_sessions s
   where s.token_hash = encode(extensions.digest(coalesce(public.mp_request_header('x-mp-session'), ''), 'sha256'), 'hex')
     and s.expires_at > now()
$$;

create or replace function public.mp_has_role(p_role text)
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (select 1 from public.manager_roles r
                  where r.manager_id = public.mp_session_manager() and r.role = p_role)
$$;

create or replace function public.mp_manager_json(p_id uuid)
returns json language sql stable security definer
set search_path = public
as $$
  select json_build_object(
           'id', m.id, 'name', m.name, 'activity', m.activity,
           'roles', coalesce((select json_agg(r.role order by r.role) from public.manager_roles r where r.manager_id = m.id), '[]'::json))
    from public.managers m where m.id = p_id
$$;

-- PIN check with throttling. Returns 'ok' | 'bad' | 'locked'.
-- Limits: 10 failures / 15 min per IP, 20 failures / hour per manager.
create or replace function public.mp_verify_pin(p_id uuid, p_pin text, p_source text)
returns text language plpgsql security definer
set search_path = public, extensions
as $$
declare
  v_ip   text := public.mp_client_ip();
  v_hash text;
  v_ok   boolean;
begin
  if (select count(*) from public.manager_login_attempts
       where ip = v_ip and not ok and at > now() - interval '15 minutes') >= 10
  or (select count(*) from public.manager_login_attempts
       where manager_id = p_id and not ok and at > now() - interval '1 hour') >= 20 then
    return 'locked';
  end if;

  select m.pin_hash into v_hash from public.managers m where m.id = p_id;
  v_ok := v_hash is not null and coalesce(p_pin, '') ~ '^[0-9]{4}$'
          and extensions.crypt(p_pin, v_hash) = v_hash;

  insert into public.manager_login_attempts(manager_id, ip, ok, source)
  values (p_id, v_ip, v_ok, left(coalesce(p_source, ''), 40));

  -- housekeeping
  delete from public.manager_login_attempts where at < now() - interval '30 days';
  delete from public.manager_sessions where expires_at < now() - interval '1 day';

  return case when v_ok then 'ok' else 'bad' end;
end $$;

-- ---------------------------------------------------------------- login RPCs
-- login screen list: no PIN, phone or email
create or replace function public.manager_list()
returns json language sql stable security definer
set search_path = public
as $$
  select coalesce(json_agg(json_build_object('id', m.id, 'name', m.name, 'activity', m.activity) order by m.name), '[]'::json)
    from public.managers m
$$;

create or replace function public.manager_login(p_id uuid, p_pin text)
returns json language plpgsql security definer
set search_path = public, extensions
as $$
declare
  v_res   text;
  v_token text;
  v_exp   timestamptz := now() + interval '12 hours';
begin
  v_res := public.mp_verify_pin(p_id, p_pin, 'login');
  if v_res <> 'ok' then
    return json_build_object('ok', false, 'error', v_res);
  end if;
  v_token := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.manager_sessions(token_hash, manager_id, expires_at)
  values (encode(extensions.digest(v_token, 'sha256'), 'hex'), p_id, v_exp);
  return json_build_object('ok', true, 'token', v_token, 'expires_at', v_exp,
                           'manager', public.mp_manager_json(p_id));
end $$;

-- validate a stored token (page load); slides the expiry to now()+12h
create or replace function public.manager_session(p_token text)
returns json language plpgsql security definer
set search_path = public, extensions
as $$
declare
  v_mgr uuid;
begin
  update public.manager_sessions
     set last_seen = now(), expires_at = now() + interval '12 hours'
   where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
     and expires_at > now()
  returning manager_id into v_mgr;
  if v_mgr is null then
    return json_build_object('ok', false);
  end if;
  return json_build_object('ok', true, 'manager', public.mp_manager_json(v_mgr));
end $$;

create or replace function public.manager_logout(p_token text)
returns void language sql security definer
set search_path = public, extensions
as $$
  delete from public.manager_sessions
   where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
$$;

-- for the WhatsApp bot (team-briefing) while old pages still send id+PIN; same throttling
create or replace function public.manager_check_pin(p_id uuid, p_pin text)
returns json language plpgsql security definer
set search_path = public, extensions
as $$
declare
  v_res text;
begin
  v_res := public.mp_verify_pin(p_id, p_pin, 'bot');
  if v_res <> 'ok' then
    return json_build_object('ok', false, 'error', v_res);
  end if;
  return json_build_object('ok', true, 'manager', public.mp_manager_json(p_id));
end $$;

-- ---------------------------------------------------------------- public aggregates (dashboard.html, tv-quarter.html)
-- hours per activity for one day (no per-agent rows)
create or replace function public.public_hours_by_activity(p_date date)
returns json language sql stable security definer
set search_path = public
as $$
  select coalesce(json_agg(r), '[]'::json) from (
    select w.activity,
           sum(w.hours) as hours,
           (array_agg(w.updated_by order by w.updated_at desc nulls last))[1] as updated_by,
           max(w.updated_at) as updated_at
      from public.work_hours w
     where w.work_date = p_date
     group by w.activity
  ) r
$$;

create or replace function public.public_manager_calls(p_date date)
returns json language sql stable security definer
set search_path = public
as $$
  select coalesce(json_agg(r), '[]'::json) from (
    select c.calls_overdue, c.in_treatment_overdue, c.calls_oldest_date, c.treatment_oldest_date,
           c.updated_by, c.updated_at
      from public.manager_calls c
     where c.work_date = p_date
  ) r
$$;

-- per manager: timed active checklist items + whether done on p_date (no task text, no notes)
create or replace function public.public_checklist_status(p_date date)
returns json language sql stable security definer
set search_path = public
as $$
  select coalesce(json_agg(r order by r.manager_name, r.task_time), '[]'::json) from (
    select i.manager_name, i.id as item_id, i.task_time, i.day_of_week,
           exists (select 1 from public.checklist_completions c
                    where c.item_id = i.id and c.work_date = p_date) as done
      from public.checklist_items i
     where i.active and i.task_time is not null
       and i.manager_name in (select m.name from public.managers m)
  ) r
$$;

-- ---------------------------------------------------------------- handover.html (no login by owner decision)
create or replace function public.handover_state()
returns json language sql stable security definer
set search_path = public
as $$
  select coalesce(json_agg(json_build_object('setting_key', a.setting_key, 'setting_value', a.setting_value)), '[]'::json)
    from public.alert_settings a
   where a.setting_key like 'handover:%'
$$;

create or replace function public.handover_save(p_key text, p_value text)
returns boolean language plpgsql security definer
set search_path = public
as $$
declare
  v_key text := 'handover:' || coalesce(p_key, '');
begin
  if p_key is null or p_key !~ '^[A-Za-z0-9_.:-]{1,100}$' then
    raise exception 'bad key';
  end if;
  if length(coalesce(p_value, '')) > 5000 then
    raise exception 'value too long';
  end if;
  update public.alert_settings set setting_value = coalesce(p_value, ''), updated_at = now()
   where setting_key = v_key;
  if not found then
    if (select count(*) from public.alert_settings where setting_key like 'handover:%') >= 2000 then
      raise exception 'too many handover keys';
    end if;
    insert into public.alert_settings(setting_key, setting_value, updated_at)
    values (v_key, coalesce(p_value, ''), now());
  end if;
  return true;
end $$;

create or replace function public.handover_delete(p_keys text[])
returns integer language plpgsql security definer
set search_path = public
as $$
declare
  v_n integer;
begin
  if p_keys is null or array_length(p_keys, 1) is null then return 0; end if;
  if array_length(p_keys, 1) > 500 then raise exception 'too many keys'; end if;
  delete from public.alert_settings
   where setting_key = any (select 'handover:' || k from unnest(p_keys) k where k ~ '^[A-Za-z0-9_.:-]{1,100}$');
  get diagnostics v_n = row_count;
  return v_n;
end $$;

-- names + active checklist of the two managers the handover page is about (fixed ids, as in handover.html)
create or replace function public.handover_tasks()
returns json language sql stable security definer
set search_path = public
as $$
  with mg as (
    select m.id, m.name from public.managers m
     where m.id in ('78f9b04f-7e3c-4110-8516-5a78119d05fa', '88772836-0633-4ef1-a049-82a48b10f16d')
  )
  select json_build_object(
    'managers', coalesce((select json_agg(json_build_object('id', id, 'name', name)) from mg), '[]'::json),
    'items', coalesce((
      select json_agg(json_build_object('manager_name', i.manager_name, 'day_of_week', i.day_of_week,
                                        'task_time', i.task_time, 'task_text', i.task_text, 'sort_order', i.sort_order)
                      order by i.task_time nulls last, i.sort_order)
        from public.checklist_items i
       where i.active and i.manager_name in (select name from mg)), '[]'::json))
$$;

-- ---------------------------------------------------------------- privileges
-- internal helpers: not callable by clients (mp_session_manager / mp_has_role / mp_request_header must stay
-- executable for anon because RLS policies of step 2 call them while running as anon; they only reveal the
-- caller's own session)
revoke all on function public.mp_verify_pin(uuid, text, text) from public, anon, authenticated;
revoke all on function public.mp_manager_json(uuid)            from public, anon, authenticated;
revoke all on function public.mp_managers_pin_trg()            from public, anon, authenticated;

grant execute on function public.mp_request_header(text)  to anon, authenticated;
grant execute on function public.mp_client_ip()           to anon, authenticated;
grant execute on function public.mp_session_manager()     to anon, authenticated;
grant execute on function public.mp_has_role(text)        to anon, authenticated;

grant execute on function public.manager_list()                    to anon, authenticated;
grant execute on function public.manager_login(uuid, text)         to anon, authenticated;
grant execute on function public.manager_session(text)             to anon, authenticated;
grant execute on function public.manager_logout(text)              to anon, authenticated;
grant execute on function public.manager_check_pin(uuid, text)     to anon, authenticated;
grant execute on function public.public_hours_by_activity(date)    to anon, authenticated;
grant execute on function public.public_manager_calls(date)        to anon, authenticated;
grant execute on function public.public_checklist_status(date)     to anon, authenticated;
grant execute on function public.handover_state()                  to anon, authenticated;
grant execute on function public.handover_save(text, text)         to anon, authenticated;
grant execute on function public.handover_delete(text[])           to anon, authenticated;
grant execute on function public.handover_tasks()                  to anon, authenticated;
