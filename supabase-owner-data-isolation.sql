-- Isolate boarding-house records by owner without deleting existing data.
-- Existing rows are assigned to Al3XXgArchika@gmail.com; the other owner starts empty.

begin;

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

alter table public.rooms
  add column if not exists owner_id uuid references auth.users (id);

alter table public.tenants
  add column if not exists owner_id uuid references auth.users (id);

do $$
declare
  v_owner_id uuid;
begin
  select id into v_owner_id
  from auth.users
  where lower(btrim(email)) = lower(btrim('Al3XXgArchika@gmail.com'))
    and raw_app_meta_data ->> 'role' = 'owner';

  if v_owner_id is null then
    raise exception 'Could not find owner account Al3XXgArchika@gmail.com. Create or assign that owner account before running this migration.';
  end if;

  update public.rooms
  set owner_id = v_owner_id
  where owner_id is null;

  update public.tenants
  set owner_id = v_owner_id
  where owner_id is null;
end;
$$;

alter table public.rooms
  alter column owner_id set not null;

alter table public.tenants
  alter column owner_id set not null;

alter table public.rooms
  drop constraint if exists rooms_number_key,
  drop constraint if exists rooms_owner_number_key,
  add constraint rooms_owner_number_key unique (owner_id, number);

create index if not exists idx_rooms_owner_id on public.rooms (owner_id);
create index if not exists idx_tenants_owner_id on public.tenants (owner_id);

alter table public.rooms enable row level security;
alter table public.tenants enable row level security;
alter table public.payments enable row level security;
alter table public.loans enable row level security;
alter table public.room_requests enable row level security;

drop policy if exists "anyone reads rooms" on public.rooms;
drop policy if exists "bords owner access rooms" on public.rooms;
drop policy if exists "tenant reads rooms in own house" on public.rooms;
drop policy if exists "bords tenant reads rooms" on public.rooms;
drop policy if exists "owner manages rooms" on public.rooms;
drop policy if exists "bords owner manages rooms" on public.rooms;

drop policy if exists "bords owner access tenants" on public.tenants;
drop policy if exists "tenant reads own profile or active list" on public.tenants;
drop policy if exists "tenant reads own profile" on public.tenants;
drop policy if exists "tenant inserts own profile" on public.tenants;
drop policy if exists "tenant updates own profile" on public.tenants;
drop policy if exists "owner manages tenants" on public.tenants;
drop policy if exists "bords tenant reads own profile" on public.tenants;
drop policy if exists "bords tenant creates own profile" on public.tenants;
drop policy if exists "bords tenant updates own profile" on public.tenants;
drop policy if exists "bords owner manages tenants" on public.tenants;

drop policy if exists "bords owner access payments" on public.payments;
drop policy if exists "tenant reads own payments" on public.payments;
drop policy if exists "tenant submits own payments" on public.payments;
drop policy if exists "tenant updates own pending payments" on public.payments;
drop policy if exists "owner manages payments" on public.payments;
drop policy if exists "bords tenant reads own payments" on public.payments;
drop policy if exists "bords tenant submits own payments" on public.payments;
drop policy if exists "bords tenant resubmits own unreviewed payments" on public.payments;
drop policy if exists "bords owner manages payments" on public.payments;

drop policy if exists "bords owner access loans" on public.loans;
drop policy if exists "tenant reads related loans" on public.loans;
drop policy if exists "tenant requests loans" on public.loans;
drop policy if exists "owner manages loans" on public.loans;
drop policy if exists "bords tenant reads related loans" on public.loans;
drop policy if exists "bords tenant requests loans" on public.loans;
drop policy if exists "bords owner manages loans" on public.loans;

drop policy if exists "bords owner access room requests" on public.room_requests;
drop policy if exists "tenant reads own room requests" on public.room_requests;
drop policy if exists "tenant submits room requests" on public.room_requests;
drop policy if exists "owner manages room requests" on public.room_requests;
drop policy if exists "bords tenant reads own room requests" on public.room_requests;
drop policy if exists "bords tenant requests rooms" on public.room_requests;
drop policy if exists "bords owner manages room requests" on public.room_requests;

create policy "tenant reads rooms in own house"
  on public.rooms for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and owner_id = (
      select t.owner_id
      from public.tenants t
      where t.user_id = (select auth.uid())
    )
  );

create policy "owner manages rooms"
  on public.rooms for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  );

create policy "tenant reads own profile"
  on public.tenants for select to authenticated
  using (
    user_id = (select auth.uid())
    or (
      (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
      and owner_id = (select auth.uid())
    )
  );

create policy "owner manages tenants"
  on public.tenants for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  );

create policy "tenant reads own payments"
  on public.payments for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and
    exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  );

create policy "tenant submits own payments"
  on public.payments for insert to authenticated
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and status = 'Pending review'
    and reviewed_at is null
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  );

create policy "tenant updates own pending payments"
  on public.payments for update to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and
    status in ('Declined', 'Due', 'Overdue', 'Unpaid', 'Partial')
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and status = 'Pending review'
    and reviewed_at is null
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  );

create policy "owner manages payments"
  on public.payments for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.owner_id = (select auth.uid())
    )
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.owner_id = (select auth.uid())
    )
  );

create policy "tenant reads related loans"
  on public.loans for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and exists (
      select 1 from public.tenants t
      where (t.id = borrower_id or t.id = lender_id)
        and t.user_id = (select auth.uid())
    )
  );

create policy "tenant requests loans"
  on public.loans for insert to authenticated
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and status = 'Pending'
    and borrower_id <> lender_id
    and exists (
      select 1
      from public.tenants borrower
      join public.tenants lender on lender.id = lender_id
      where borrower.id = borrower_id
        and borrower.user_id = (select auth.uid())
        and borrower.owner_id = lender.owner_id
    )
  );

create policy "owner manages loans"
  on public.loans for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and exists (
      select 1 from public.tenants t
      where t.id = borrower_id and t.owner_id = (select auth.uid())
    )
    and exists (
      select 1 from public.tenants t
      where t.id = lender_id and t.owner_id = (select auth.uid())
    )
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and exists (
      select 1 from public.tenants t
      where t.id = borrower_id and t.owner_id = (select auth.uid())
    )
    and exists (
      select 1 from public.tenants t
      where t.id = lender_id and t.owner_id = (select auth.uid())
    )
  );

create policy "tenant reads own room requests"
  on public.room_requests for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and
    exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  );

create policy "tenant submits room requests"
  on public.room_requests for insert to authenticated
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and status = 'Pending'
    and exists (
      select 1
      from public.tenants t
      join public.rooms r on r.id = room_requests.room_id
      where t.id = room_requests.tenant_id
        and t.user_id = (select auth.uid())
        and r.owner_id = t.owner_id
    )
  );

create policy "owner manages room requests"
  on public.room_requests for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.owner_id = (select auth.uid())
    )
    and exists (
      select 1 from public.rooms r
      where r.id = room_id and r.owner_id = (select auth.uid())
    )
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.owner_id = (select auth.uid())
    )
    and exists (
      select 1 from public.rooms r
      where r.id = room_id and r.owner_id = (select auth.uid())
    )
  );

create or replace view public.tenant_directory with (security_invoker = false) as
  select id, name
  from public.tenants
  where status = 'Active'
    and (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and owner_id = (
      select t.owner_id
      from public.tenants t
      where t.user_id = (select auth.uid())
    );

create or replace view public.room_availability with (security_invoker = false) as
  select
    r.id,
    r.number,
    r.type,
    r.beds,
    r.monthly_rent,
    r.condition,
    count(t.id)::integer as occupied_beds
  from public.rooms r
  left join public.tenants t
    on t.room_id = r.id and t.status = 'Active' and t.owner_id = r.owner_id
  where (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and r.owner_id = (
      select t.owner_id
      from public.tenants t
      where t.user_id = (select auth.uid())
    )
  group by r.id, r.number, r.type, r.beds, r.monthly_rent, r.condition;

grant select on public.tenant_directory, public.room_availability to authenticated;

create or replace function private.set_tenant_role_on_verified_signup()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.email_confirmed_at is not null
    and new.raw_user_meta_data ->> 'signup_type' = 'tenant'
    and coalesce(new.raw_app_meta_data ->> 'role', '') in ('', 'tenant')
  then
    new.raw_app_meta_data :=
      coalesce(new.raw_app_meta_data, '{}'::jsonb) || '{"role":"tenant"}'::jsonb;
  end if;
  return new;
end;
$$;

create or replace function private.create_verified_tenant_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_tenant_id uuid;
begin
  if new.email is null
    or new.email_confirmed_at is null
    or new.raw_user_meta_data ->> 'signup_type' is distinct from 'tenant'
    or new.raw_app_meta_data ->> 'role' is distinct from 'tenant'
  then
    return new;
  end if;

  select t.id into v_tenant_id
  from public.tenants t
  where lower(btrim(t.email)) = lower(btrim(new.email))
    and t.user_id is null
  limit 1;

  if v_tenant_id is not null then
    update public.tenants
    set user_id = new.id
    where id = v_tenant_id and user_id is null;
  end if;

  return new;
end;
$$;

create or replace function private.link_existing_tenant_account()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid;
begin
  if new.email is null or btrim(new.email) = '' or new.user_id is not null then
    return new;
  end if;

  select u.id into v_user_id
  from auth.users u
  where lower(btrim(u.email)) = lower(btrim(new.email))
    and u.email_confirmed_at is not null
    and coalesce(u.raw_app_meta_data ->> 'role', '') in ('', 'tenant')
  limit 1;

  if v_user_id is not null then
    update public.tenants set user_id = v_user_id
    where id = new.id and user_id is null;
    update auth.users
    set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"tenant"}'::jsonb
    where id = v_user_id
      and coalesce(raw_app_meta_data ->> 'role', '') in ('', 'tenant');
  end if;

  return new;
end;
$$;

create or replace function private.set_owner_id_for_owner_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  v_user_id uuid := auth.uid();
begin
  if v_user_id is not null
    and (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
  then
    new.owner_id := v_user_id;
  end if;
  return new;
end;
$$;

revoke all on function private.set_tenant_role_on_verified_signup() from public, anon, authenticated;
revoke all on function private.create_verified_tenant_profile() from public, anon, authenticated;
revoke all on function private.link_existing_tenant_account() from public, anon, authenticated;
revoke all on function private.set_owner_id_for_owner_insert() from public, anon, authenticated;

drop trigger if exists set_tenant_role_on_verified_signup on auth.users;
create trigger set_tenant_role_on_verified_signup
  before insert or update of email, email_confirmed_at, raw_user_meta_data
  on auth.users
  for each row
  execute function private.set_tenant_role_on_verified_signup();

drop trigger if exists create_verified_tenant_profile on auth.users;
create trigger create_verified_tenant_profile
  after insert or update of email, email_confirmed_at, raw_user_meta_data
  on auth.users
  for each row
  execute function private.create_verified_tenant_profile();

drop trigger if exists link_existing_tenant_account on public.tenants;
create trigger link_existing_tenant_account
  after insert or update of email
  on public.tenants
  for each row
  execute function private.link_existing_tenant_account();

drop trigger if exists set_owner_id_on_room_insert on public.rooms;
create trigger set_owner_id_on_room_insert
  before insert on public.rooms
  for each row
  execute function private.set_owner_id_for_owner_insert();

drop trigger if exists set_owner_id_on_tenant_insert on public.tenants;
create trigger set_owner_id_on_tenant_insert
  before insert on public.tenants
  for each row
  execute function private.set_owner_id_for_owner_insert();

do $$
declare
  v_link record;
begin
  for v_link in
    select u.id as user_id, t.id as tenant_id
    from auth.users u
    join public.tenants t
      on lower(btrim(t.email)) = lower(btrim(u.email))
    where u.email_confirmed_at is not null
      and t.user_id is null
      and coalesce(u.raw_app_meta_data ->> 'role', '') in ('', 'tenant')
  loop
    update public.tenants
    set user_id = v_link.user_id
    where id = v_link.tenant_id and user_id is null;

    update auth.users
    set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"tenant"}'::jsonb
    where id = v_link.user_id
      and coalesce(raw_app_meta_data ->> 'role', '') in ('', 'tenant');
  end loop;
end;
$$;

create or replace function public.ensure_tenant_profile()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid := auth.uid();
  v_email text;
  v_tenant_id uuid;
begin
  if v_user_id is null then
    return jsonb_build_object('success', false, 'error', 'Not authenticated');
  end if;

  select email into v_email
  from auth.users
  where id = v_user_id
    and coalesce(raw_app_meta_data ->> 'role', '') in ('', 'tenant');

  if v_email is null then
    return jsonb_build_object('success', false, 'error', 'This account is not a tenant account.');
  end if;

  select id into v_tenant_id
  from public.tenants
  where user_id = v_user_id
  limit 1;

  if v_tenant_id is null then
    select id into v_tenant_id
    from public.tenants
    where lower(btrim(email)) = lower(btrim(v_email))
      and user_id is null
    limit 1;
    if v_tenant_id is not null then
      update public.tenants set user_id = v_user_id where id = v_tenant_id;
    end if;
  end if;

  if v_tenant_id is null then
    return jsonb_build_object('success', false, 'error', 'No tenant record matches your email. Ask the Owner to add you first.');
  end if;

  update auth.users
  set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"tenant"}'::jsonb
  where id = v_user_id
    and coalesce(raw_app_meta_data ->> 'role', '') in ('', 'tenant');

  return jsonb_build_object('success', true, 'tenant_id', v_tenant_id);
end;
$$;

grant execute on function public.ensure_tenant_profile() to authenticated;
revoke all on function public.ensure_tenant_profile() from public, anon;

create or replace function public.update_tenant_profile(
  p_name text,
  p_phone text default '',
  p_age integer default null,
  p_gender text default '',
  p_address text default '',
  p_occupation text default '',
  p_emergency_contact_name text default '',
  p_emergency_contact_phone text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid := auth.uid();
  v_email text;
begin
  if v_user_id is null or coalesce(btrim(p_name), '') = '' then
    return jsonb_build_object('success', false, 'error', 'A signed-in tenant and a name are required.');
  end if;

  select email into v_email
  from auth.users
  where id = v_user_id
    and raw_app_meta_data ->> 'role' = 'tenant';

  if v_email is null then
    return jsonb_build_object('success', false, 'error', 'This account is not a tenant account.');
  end if;

  update public.tenants
  set
    name = btrim(p_name),
    phone = coalesce(btrim(p_phone), ''),
    age = p_age,
    gender = coalesce(btrim(p_gender), ''),
    address = coalesce(btrim(p_address), ''),
    occupation = coalesce(btrim(p_occupation), ''),
    emergency_contact_name = coalesce(btrim(p_emergency_contact_name), ''),
    emergency_contact_phone = coalesce(btrim(p_emergency_contact_phone), ''),
    user_id = v_user_id
  where user_id = v_user_id
     or (
       user_id is null
       and owner_id is not null
       and lower(btrim(email)) = lower(btrim(v_email))
     );

  update auth.users
  set raw_user_meta_data = coalesce(raw_user_meta_data, '{}'::jsonb) || jsonb_build_object(
    'full_name', btrim(p_name),
    'name', btrim(p_name),
    'phone', coalesce(btrim(p_phone), ''),
    'age', p_age,
    'gender', coalesce(btrim(p_gender), ''),
    'address', coalesce(btrim(p_address), ''),
    'occupation', coalesce(btrim(p_occupation), ''),
    'emergency_contact_name', coalesce(btrim(p_emergency_contact_name), ''),
    'emergency_contact_phone', coalesce(btrim(p_emergency_contact_phone), '')
  )
  where id = v_user_id;

  return jsonb_build_object('success', true);
end;
$$;

revoke all on function public.update_tenant_profile(text, text, integer, text, text, text, text, text)
  from public, anon;
grant execute on function public.update_tenant_profile(text, text, integer, text, text, text, text, text)
  to authenticated;

create or replace function public.approve_room_request(p_request_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_req record;
  v_room record;
  v_occupied integer;
begin
  if auth.uid() is null or (auth.jwt() -> 'app_metadata' ->> 'role') <> 'owner' then
    return jsonb_build_object('success', false, 'message', 'Only the house owner can approve room requests.');
  end if;

  select * into v_req
  from public.room_requests
  where id = p_request_id
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.owner_id = auth.uid()
    )
    and exists (
      select 1 from public.rooms r
      where r.id = room_id and r.owner_id = auth.uid()
    )
  for update;

  if not found or v_req.status <> 'Pending' then
    return jsonb_build_object('success', false, 'message', 'Request is no longer pending.');
  end if;

  select * into v_room from public.rooms where id = v_req.room_id for update;
  if v_room.condition = 'Needs repair' then
    return jsonb_build_object('success', false, 'message', 'This room needs repair and cannot accept tenants.');
  end if;

  select count(*) into v_occupied
  from public.tenants
  where room_id = v_room.id and owner_id = auth.uid() and status = 'Active';
  if v_occupied >= v_room.beds then
    return jsonb_build_object('success', false, 'message', 'This room is already at full capacity.');
  end if;

  update public.tenants
  set room_id = v_room.id, monthly_rent = v_room.monthly_rent, status = 'Active'
  where id = v_req.tenant_id and owner_id = auth.uid();

  update public.room_requests
  set status = 'Approved', reviewed_at = now()
  where id = p_request_id;

  return jsonb_build_object('success', true, 'message', 'Room request approved successfully.');
end;
$$;

grant execute on function public.approve_room_request(uuid) to authenticated;
revoke all on function public.approve_room_request(uuid) from public, anon;

do $$
begin
  if to_regprocedure('public.assign_owner_role(text)') is not null then
    execute 'revoke all on function public.assign_owner_role(text) from public, anon, authenticated';
  end if;
end;
$$;

commit;
