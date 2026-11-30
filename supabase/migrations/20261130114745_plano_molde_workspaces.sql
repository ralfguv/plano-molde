begin;

create schema if not exists plano_molde_private;
revoke all on schema plano_molde_private from public, anon, authenticated;
grant usage on schema plano_molde_private to authenticated;

create table plano_molde_private.members (
  email text primary key check (email = lower(email))
);

alter table plano_molde_private.members enable row level security;
grant select on plano_molde_private.members to authenticated;

create policy "Read own membership" on plano_molde_private.members
  for select to authenticated
  using (email = lower((select auth.jwt()) ->> 'email'));

create table public.plano_molde_workspaces (
  owner_id uuid primary key references auth.users(id) on delete cascade,
  revision bigint not null default 1 check (revision > 0),
  payload jsonb not null check (
    jsonb_typeof(payload) = 'object'
    and payload ->> 'format' = 'encaixe-dados'
    and payload ->> 'version' = '1'
    and jsonb_typeof(payload -> 'projects') = 'array'
    and jsonb_typeof(payload -> 'catalog') = 'object'
  )
);

alter table public.plano_molde_workspaces enable row level security;
revoke all on public.plano_molde_workspaces from public, anon, authenticated;
grant select, insert on public.plano_molde_workspaces to authenticated;
grant update (revision, payload) on public.plano_molde_workspaces to authenticated;

create policy "Manage own authorized workspace" on public.plano_molde_workspaces
  for all to authenticated
  using (
    owner_id = (select auth.uid())
    and exists (select 1 from plano_molde_private.members)
  )
  with check (
    owner_id = (select auth.uid())
    and exists (select 1 from plano_molde_private.members)
  );

create function public.plano_molde_has_access() returns boolean
  language sql stable security invoker set search_path = ''
  as $$ select exists (select 1 from plano_molde_private.members) $$;

revoke all on function public.plano_molde_has_access() from public, anon, authenticated;
grant execute on function public.plano_molde_has_access() to authenticated;

commit;
