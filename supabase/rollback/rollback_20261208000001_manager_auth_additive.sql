-- ROLLBACK of step 1 (additive). Run rollback of step 2 first if step 2 was applied.
-- Removes every object step 1 created. managers.id_last4 is untouched (still the plaintext PIN until step 3).
-- NOTE: after this the NEW pages cannot log in (they need manager_login) - revert the client PR together.

drop trigger if exists mp_managers_pin on public.managers;

drop function if exists public.handover_tasks();
drop function if exists public.handover_delete(text[]);
drop function if exists public.handover_save(text, text);
drop function if exists public.handover_state();
drop function if exists public.public_checklist_status(date);
drop function if exists public.public_manager_calls(date);
drop function if exists public.public_hours_by_activity(date);
drop function if exists public.manager_check_pin(uuid, text);
drop function if exists public.manager_logout(text);
drop function if exists public.manager_session(text);
drop function if exists public.manager_login(uuid, text);
drop function if exists public.manager_list();
drop function if exists public.mp_verify_pin(uuid, text, text);
drop function if exists public.mp_manager_json(uuid);
drop function if exists public.mp_has_role(text);
drop function if exists public.mp_session_manager();
drop function if exists public.mp_client_ip();
drop function if exists public.mp_request_header(text);
drop function if exists public.mp_managers_pin_trg();

drop table if exists public.manager_login_attempts;
drop table if exists public.manager_sessions;
drop table if exists public.manager_roles;

alter table public.managers drop column if exists pin_hash;
