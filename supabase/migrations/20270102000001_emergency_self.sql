-- שגרת חירום - דף עובד (emergency.html): עובד נכנס עם 4 ספרות אחרונות של ת"ז ומסמן לבד את הכשירות.
-- הנתונים באותה רשומה שהמנהלים עורכים בלשונית "עבודה בשגרת חירום":
--   special_tasks, task_date = '2000-01-01', hours = 0, notes = JSON {vpn,pc,net,quiet,head,days,by,at,self_at}
-- העובד לא מקבל גישה לטבלאות. רק 2 פונקציות:
--   emergency_agents()                      - שם + מחלקה של עובדים פעילים (בלי ת"ז/טלפון)
--   emergency_self(p_agent, p_last4, p_data) - בדיקת 4 ספרות בשרת + קריאה/שמירה של הסימונים של העובד עצמו
-- הגבלת ניסיונות: 10 שגויים ב-15 דק' לכל IP, 8 שגויים בשעה לכל עובד.

create table if not exists public.emergency_fail (
  id        bigserial primary key,
  agent_key text not null,
  ip        text not null,
  at        timestamptz not null default now()
);
create index if not exists emergency_fail_at_idx on public.emergency_fail(at);
alter table public.emergency_fail enable row level security;
revoke all on public.emergency_fail from anon, authenticated;

create or replace function public.emergency_agents()
returns json language sql stable security definer
set search_path = public
as $$
  select coalesce(json_agg(json_build_object('id', r.id::text, 'name', r.name, 'activity', r.activity)
                           order by r.activity, r.name), '[]'::json)
    from public.agents_roster r
   where r.active is true
$$;

create or replace function public.emergency_self(p_agent text, p_last4 text, p_data json default null)
returns json language plpgsql security definer
set search_path = public
as $$
declare
  v_ip    text := public.mp_client_ip();
  v_name  text;
  v_act   text;
  v_idnum text;
  v_row   record;
  v_old   jsonb := '{}'::jsonb;
  v_new   jsonb;
  k       text;
begin
  if p_agent is null or p_last4 is null or p_last4 !~ '^[0-9]{4}$' then
    return json_build_object('status', 'bad');
  end if;

  delete from public.emergency_fail where at < now() - interval '1 day';
  if (select count(*) from public.emergency_fail where ip = v_ip and at > now() - interval '15 minutes') >= 10
     or (select count(*) from public.emergency_fail where agent_key = p_agent and at > now() - interval '1 hour') >= 8 then
    return json_build_object('status', 'locked');
  end if;

  select r.name, r.activity, regexp_replace(coalesce(r.id_number::text, ''), '\D', '', 'g')
    into v_name, v_act, v_idnum
    from public.agents_roster r
   where r.id::text = p_agent and r.active is true;

  if v_name is null or length(v_idnum) < 4 or right(v_idnum, 4) <> p_last4 then
    insert into public.emergency_fail(agent_key, ip) values (p_agent, v_ip);
    return json_build_object('status', 'bad');
  end if;

  select s.id, s.notes into v_row
    from public.special_tasks s
   where s.agent_id::text = p_agent and s.task_date = date '2000-01-01'
   order by s.created_at desc nulls last limit 1;
  if v_row.id is not null then
    begin v_old := coalesce(v_row.notes::jsonb, '{}'::jsonb); exception when others then v_old := '{}'::jsonb; end;
  end if;

  if p_data is null then
    return json_build_object('status', 'ok', 'name', v_name, 'activity', v_act, 'data', v_old);
  end if;

  -- העובד משנה רק את 5 הסימונים. הלו"ז (days) נשאר בידי המנהל.
  v_new := v_old;
  foreach k in array array['vpn','pc','net','quiet','head'] loop
    v_new := jsonb_set(v_new, array[k], to_jsonb(coalesce((p_data ->> k)::boolean, false)));
  end loop;
  v_new := v_new || jsonb_build_object('by', v_name || ' (עובד)', 'at', now(), 'self_at', now());

  if v_row.id is not null then
    update public.special_tasks
       set notes = v_new::text, created_by = v_name || ' (עובד)'
     where id = v_row.id;
  else
    insert into public.special_tasks(agent_id, agent_name, activity, task_date, hours, notes, created_by)
    select r.id, r.name, r.activity, date '2000-01-01', 0, v_new::text, v_name || ' (עובד)'
      from public.agents_roster r where r.id::text = p_agent;
  end if;

  return json_build_object('status', 'ok', 'name', v_name, 'activity', v_act, 'data', v_new);
end $$;

revoke all on function public.emergency_agents() from public;
revoke all on function public.emergency_self(text, text, json) from public;
grant execute on function public.emergency_agents() to anon, authenticated;
grant execute on function public.emergency_self(text, text, json) to anon, authenticated;
