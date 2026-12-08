-- MANAGER-PAGE security, step 3 of 3 (OPTIONAL, run ~1 week after step 2 is stable).
-- Removes the plaintext PIN (managers.id_last4). From now on only pin_hash (bcrypt) exists.
-- Prerequisites: every manager has pin_hash (check below), WhatsApp bot uses manager_session/manager_check_pin
-- (bot PR), no other reader of id_last4 (Edge Functions checklist-alerts / manager-daily-summary do not read it).
-- IRREVERSIBLE for existing PINs: a rollback cannot bring back the plaintext; an admin simply sets a new PIN.

do $$
begin
  if exists (select 1 from public.managers where pin_hash is null and coalesce(id_last4, '') <> '') then
    raise exception 'some managers have no pin_hash yet - run step 1 backfill first';
  end if;
end $$;

-- the admin "edit manager" screen still PATCHes id_last4: hash it and drop the plaintext on the way in
create or replace function public.mp_managers_pin_trg()
returns trigger language plpgsql security definer
set search_path = public, extensions
as $$
begin
  if new.id_last4 is not null and new.id_last4 <> ''
     and (tg_op = 'INSERT' or new.id_last4 is distinct from old.id_last4) then
    new.pin_hash := extensions.crypt(new.id_last4, extensions.gen_salt('bf', 8));
    if tg_op = 'UPDATE' then
      delete from public.manager_sessions where manager_id = new.id;
    end if;
  end if;
  new.id_last4 := null;
  return new;
end $$;
revoke all on function public.mp_managers_pin_trg() from public, anon, authenticated;

-- id_last4 may be NOT NULL in the original schema
alter table public.managers alter column id_last4 drop not null;
update public.managers set id_last4 = null where id_last4 is not null;
