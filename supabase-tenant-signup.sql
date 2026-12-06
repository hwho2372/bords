-- Requires supabase-owner-data-isolation.sql to be run first.

alter table public.tenants
  alter column room_id drop not null;

alter table public.tenants
  alter column phone drop not null;

alter table public.tenants
  alter column phone set default '';

alter table public.tenants
  add column if not exists email text;

alter table public.tenants
  add column if not exists user_id uuid unique references auth.users (id) on delete set null;

create unique index if not exists tenants_email_normalized_key
  on public.tenants (lower(btrim(email)))
  where email is not null and btrim(email) <> '';

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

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

revoke all on function private.set_tenant_role_on_verified_signup() from public, anon, authenticated;

create or replace function private.create_verified_tenant_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  matched_tenant_id uuid;
begin
  if new.email is null
    or new.email_confirmed_at is null
    or (new.raw_user_meta_data ->> 'signup_type') is distinct from 'tenant'
    or (new.raw_app_meta_data ->> 'role') is distinct from 'tenant'
  then
    return new;
  end if;

  if exists (
    select 1
    from public.tenants t
    where t.user_id = new.id
  ) then
    return new;
  end if;

  select t.id
  into matched_tenant_id
  from public.tenants t
  where lower(btrim(t.email)) = lower(btrim(new.email))
    and t.owner_id is not null
    and t.user_id is null
  limit 1;

  if matched_tenant_id is not null then
    update public.tenants
    set user_id = new.id
    where id = matched_tenant_id
      and user_id is null;
  end if;

  return new;
end;
$$;

revoke all on function private.create_verified_tenant_profile() from public, anon, authenticated;

drop trigger if exists link_verified_tenant_from_auth on auth.users;
drop trigger if exists set_tenant_role_on_verified_signup on auth.users;
create trigger set_tenant_role_on_verified_signup
  before insert or update of email, email_confirmed_at
  on auth.users
  for each row
  execute function private.set_tenant_role_on_verified_signup();

drop trigger if exists create_verified_tenant_profile on auth.users;
create trigger create_verified_tenant_profile
  after insert or update of email, email_confirmed_at
  on auth.users
  for each row
  execute function private.create_verified_tenant_profile();

drop trigger if exists link_verified_tenant_from_record on public.tenants;
drop function if exists private.link_verified_tenant_from_record();
drop function if exists private.link_verified_tenant_account(uuid);

do $$
declare
  tenant_link record;
begin
  for tenant_link in
    select u.id as user_id, t.id as tenant_id
    from auth.users u
    join public.tenants t
      on lower(btrim(t.email)) = lower(btrim(u.email))
    where u.email_confirmed_at is not null
      and t.user_id is null
      and coalesce(u.raw_app_meta_data ->> 'role', '') in ('', 'tenant')
  loop
    update public.tenants
    set user_id = tenant_link.user_id
    where id = tenant_link.tenant_id
      and user_id is null;

    if found then
      update auth.users
      set raw_app_meta_data =
        coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"tenant"}'::jsonb
      where id = tenant_link.user_id;
    end if;
  end loop;
end;
$$;

grant select (email) on public.tenants to authenticated;

drop trigger if exists link_existing_tenant_account on public.tenants;
drop function if exists private.link_existing_tenant_account();

create or replace function private.link_existing_tenant_account()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  matched_user_id uuid;
begin
  if new.email is null or btrim(new.email) = '' or new.user_id is not null then
    return new;
  end if;

  select u.id
  into matched_user_id
  from auth.users u
  where lower(btrim(u.email)) = lower(btrim(new.email))
    and u.email_confirmed_at is not null
    and coalesce(u.raw_app_meta_data ->> 'role', '') in ('', 'tenant')
  limit 1;

  if matched_user_id is not null then
    update public.tenants
    set user_id = matched_user_id
    where id = new.id
      and user_id is null;

    update auth.users
    set raw_app_meta_data =
      coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"tenant"}'::jsonb
    where id = matched_user_id;
  end if;

  return new;
end;
$$;

revoke all on function private.link_existing_tenant_account() from public, anon, authenticated;

create trigger link_existing_tenant_account
  after insert or update of email
  on public.tenants
  for each row
  execute function private.link_existing_tenant_account();
