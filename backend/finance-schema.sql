create table public.finance_backups (
 user_id uuid primary key references auth.users(id) on delete cascade,
 payload jsonb not null check (jsonb_typeof(payload)='object' and octet_length(payload::text) <= 2097152),
 revision integer not null default 1 check (revision > 0),
 updated_at timestamptz not null default now()
);
create table public.finance_consents (
 user_id uuid not null references auth.users(id) on delete cascade,
 policy_version text not null check(policy_version='2026-12-23'),
 accepted_at timestamptz not null default now(),
 primary key (user_id,policy_version)
);
alter table public.finance_backups enable row level security;
alter table public.finance_consents enable row level security;
revoke all on public.finance_backups, public.finance_consents from anon, authenticated;
grant select, insert, update, delete on public.finance_backups to authenticated;
grant select, insert on public.finance_consents to authenticated;
create policy backup_select on public.finance_backups for select to authenticated using ((select auth.uid())=user_id);
create policy backup_insert on public.finance_backups for insert to authenticated with check ((select auth.uid())=user_id and exists(select 1 from public.finance_consents c where c.user_id=(select auth.uid()) and c.policy_version='2026-12-23'));
create policy backup_update on public.finance_backups for update to authenticated using ((select auth.uid())=user_id) with check ((select auth.uid())=user_id and exists(select 1 from public.finance_consents c where c.user_id=(select auth.uid()) and c.policy_version='2026-12-23'));
create policy backup_delete on public.finance_backups for delete to authenticated using ((select auth.uid())=user_id);
create policy consent_select on public.finance_consents for select to authenticated using ((select auth.uid())=user_id);
create policy consent_insert on public.finance_consents for insert to authenticated with check ((select auth.uid())=user_id and policy_version='2026-12-23');
revoke insert on public.finance_consents from authenticated;
grant insert(user_id,policy_version) on public.finance_consents to authenticated;
create function public.finance_backup_stamp() returns trigger language plpgsql security invoker set search_path='' as $$ begin new.updated_at=now(); if TG_OP='UPDATE' then new.revision=old.revision+1; else new.revision=1; end if; return new; end $$;
create trigger finance_backup_stamp before insert or update on public.finance_backups for each row execute function public.finance_backup_stamp();