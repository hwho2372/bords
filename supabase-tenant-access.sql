-- Run supabase-owner-data-isolation.sql first; this script assumes owner_id is present.

alter table public.tenants
  alter column room_id drop not null;

alter table public.tenants
  alter column phone drop not null;

alter table public.tenants
  alter column phone set default '';

alter table public.tenants
  add column if not exists user_id uuid unique references auth.users (id) on delete set null;

create unique index if not exists payments_tenant_month_key
  on public.payments (tenant_id, month);

create unique index if not exists room_requests_one_pending_per_tenant
  on public.room_requests (tenant_id)
  where status = 'Pending';

create unique index if not exists loans_one_pending_per_pair
  on public.loans (borrower_id, lender_id)
  where status = 'Pending';

create index if not exists idx_tenants_room_id on public.tenants (room_id);
create index if not exists idx_tenants_user_id on public.tenants (user_id);
create index if not exists idx_room_requests_room_status on public.room_requests (room_id, status);
create index if not exists idx_loans_borrower_status on public.loans (borrower_id, status);
create index if not exists idx_loans_lender_status on public.loans (lender_id, status);
create index if not exists idx_payments_tenant_status on public.payments (tenant_id, status);

alter table public.rooms enable row level security;
alter table public.tenants enable row level security;
alter table public.payments enable row level security;
alter table public.loans enable row level security;
alter table public.room_requests enable row level security;

create or replace view public.tenant_directory with (security_invoker = false) as
  select id, name
  from public.tenants
  where status = 'Active'
    and (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and owner_id = (
      select t.owner_id from public.tenants t
      where t.user_id = (select auth.uid())
    );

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

    select * into v_room
    from public.rooms
    where id = v_req.room_id and owner_id = auth.uid()
    for update;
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

grant select on public.tenant_directory to authenticated;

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
      select t.owner_id from public.tenants t
      where t.user_id = (select auth.uid())
    )
  group by r.id, r.number, r.type, r.beds, r.monthly_rent, r.condition;

grant select on public.room_availability to authenticated;

drop policy if exists "bords tenant reads rooms" on public.rooms;
create policy "bords tenant reads rooms"
  on public.rooms for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and owner_id = (
      select t.owner_id from public.tenants t
      where t.user_id = (select auth.uid())
    )
  );

drop policy if exists "bords tenant reads own profile" on public.tenants;
create policy "bords tenant reads own profile"
  on public.tenants for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and user_id = (select auth.uid())
  );

drop policy if exists "bords tenant reads own payments" on public.payments;
create policy "bords tenant reads own payments"
  on public.payments for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  );

drop policy if exists "bords tenant submits own payments" on public.payments;
create policy "bords tenant submits own payments"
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

drop policy if exists "bords tenant resubmits own unreviewed payments" on public.payments;
create policy "bords tenant resubmits own unreviewed payments"
  on public.payments for update to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and status in ('Declined', 'Due', 'Overdue', 'Unpaid', 'Partial')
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

drop policy if exists "bords tenant reads related loans" on public.loans;
create policy "bords tenant reads related loans"
  on public.loans for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and (
      exists (
        select 1 from public.tenants t
        where t.id = borrower_id and t.user_id = (select auth.uid())
      )
      or exists (
        select 1 from public.tenants t
        where t.id = lender_id and t.user_id = (select auth.uid())
      )
    )
  );

drop policy if exists "bords tenant requests loans" on public.loans;
create policy "bords tenant requests loans"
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

drop policy if exists "bords tenant reads own room requests" on public.room_requests;
create policy "bords tenant reads own room requests"
  on public.room_requests for select to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
  );

drop policy if exists "bords tenant requests rooms" on public.room_requests;
create policy "bords tenant requests rooms"
  on public.room_requests for insert to authenticated
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'tenant'
    and status = 'Pending'
    and exists (
      select 1 from public.tenants t
      where t.id = tenant_id and t.user_id = (select auth.uid())
    )
    and exists (
      select 1 from public.room_availability r
      where r.id = room_id
        and r.condition <> 'Needs repair'
        and r.occupied_beds < r.beds
    )
  );

drop policy if exists "bords owner manages rooms" on public.rooms;
create policy "bords owner manages rooms"
  on public.rooms for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  );

drop policy if exists "bords owner manages tenants" on public.tenants;
create policy "bords owner manages tenants"
  on public.tenants for all to authenticated
  using (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  )
  with check (
    (auth.jwt() -> 'app_metadata' ->> 'role') = 'owner'
    and owner_id = (select auth.uid())
  );

drop policy if exists "bords owner manages payments" on public.payments;
create policy "bords owner manages payments"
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

drop policy if exists "bords owner manages loans" on public.loans;
create policy "bords owner manages loans"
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

drop policy if exists "bords owner manages room requests" on public.room_requests;
create policy "bords owner manages room requests"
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
