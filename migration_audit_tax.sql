-- =====================================================================
-- WSMS migration: audit log + tax/NUIT details + sequential invoice numbers
-- How to run: Supabase -> SQL Editor -> New query -> paste ALL -> Run.
-- Safe to run again. Test on a TEST business first.
-- =====================================================================
begin;

-- ---------------------------------------------------------------------
-- 1. Business tax details (shown on every invoice)
-- ---------------------------------------------------------------------
alter table public.businesses
  add column if not exists nuit           text,
  add column if not exists address        text,
  add column if not exists phone          text,
  add column if not exists tax_enabled    boolean       not null default false,
  add column if not exists tax_rate       numeric(5,2)  not null default 16,
  add column if not exists invoice_prefix text          not null default 'FT';

-- Each sale remembers the IVA rate that applied on the day it was made.
alter table public.sales
  add column if not exists tax_rate numeric(5,2);

-- ---------------------------------------------------------------------
-- 2. Sequential invoice numbers: PREFIX YEAR/000001, per business, per year.
--    A counter row is locked while the sale is saved, so two sales can never
--    get the same number, and a failed sale does not leave a gap.
-- ---------------------------------------------------------------------
create table if not exists public.invoice_counters (
  business_id text not null,
  year        int  not null,
  last_no     int  not null default 0,
  primary key (business_id, year)
);
alter table public.invoice_counters enable row level security;   -- no policies: only the trigger below can use it

create or replace function public.sales_assign_number()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  b   record;
  n   int;
  yr  int := extract(year from now())::int;
begin
  select tax_enabled, tax_rate, invoice_prefix
    into b
    from public.businesses
   where id::text = new.business_id::text;

  insert into public.invoice_counters as c (business_id, year, last_no)
  values (new.business_id::text, yr, 1)
  on conflict (business_id, year)
  do update set last_no = c.last_no + 1
  returning c.last_no into n;

  new.invoice_no := coalesce(nullif(b.invoice_prefix, ''), 'FT') || ' ' || yr || '/' || lpad(n::text, 6, '0');
  new.tax_rate   := case when coalesce(b.tax_enabled, false) then b.tax_rate else null end;
  return new;
end;
$$;

drop trigger if exists trg_sales_assign_number on public.sales;
create trigger trg_sales_assign_number
  before insert on public.sales
  for each row execute function public.sales_assign_number();

-- An invoice number can never be changed afterwards.
create or replace function public.sales_lock_number()
returns trigger
language plpgsql
as $$
begin
  if new.invoice_no is distinct from old.invoice_no then
    raise exception 'Invoice numbers cannot be changed.';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_sales_lock_number on public.sales;
create trigger trg_sales_lock_number
  before update on public.sales
  for each row execute function public.sales_lock_number();

-- ---------------------------------------------------------------------
-- 3. Owner saves business / tax details (checked on the server)
-- ---------------------------------------------------------------------
create or replace function public.update_business_profile(
  p_nuit           text,
  p_address        text,
  p_phone          text,
  p_tax_enabled    boolean,
  p_tax_rate       numeric,
  p_invoice_prefix text
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_biz text;
  v_prefix text := upper(btrim(coalesce(p_invoice_prefix, '')));
  v_nuit text := nullif(btrim(coalesce(p_nuit, '')), '');
begin
  select business_id::text into v_biz
    from public.profiles
   where user_id = auth.uid() and role::text = 'owner' and active;
  if v_biz is null then
    raise exception 'Only the owner can change business details.';
  end if;
  if v_nuit is not null and v_nuit !~ '^[0-9]{9}$' then
    raise exception 'NUIT must have 9 digits.';
  end if;
  if p_tax_rate is null or p_tax_rate < 0 or p_tax_rate > 100 then
    raise exception 'Enter a tax rate from 0 to 100.';
  end if;
  if v_prefix !~ '^[A-Z0-9]{1,8}$' then
    raise exception 'Invoice prefix must be 1 to 8 letters or numbers.';
  end if;

  update public.businesses
     set nuit           = v_nuit,
         address        = nullif(btrim(coalesce(p_address, '')), ''),
         phone          = nullif(btrim(coalesce(p_phone, '')), ''),
         tax_enabled    = coalesce(p_tax_enabled, false),
         tax_rate       = p_tax_rate,
         invoice_prefix = v_prefix
   where id::text = v_biz;
end;
$$;

revoke all on function public.update_business_profile(text, text, text, boolean, numeric, text) from public, anon;
grant execute on function public.update_business_profile(text, text, text, boolean, numeric, text) to authenticated;

-- ---------------------------------------------------------------------
-- 4. Audit log: who changed what, and when. Nobody can edit or delete it.
-- ---------------------------------------------------------------------
create table if not exists public.audit_log (
  id          bigint generated always as identity primary key,
  created_at  timestamptz not null default now(),
  business_id text,
  user_id     uuid,
  user_name   text,
  user_role   text,
  action      text not null,          -- INSERT / UPDATE / DELETE
  table_name  text not null,
  record_id   text,
  label       text,                   -- invoice number, product name, etc.
  old_data    jsonb,                  -- for UPDATE: only the fields that changed
  new_data    jsonb
);

create index if not exists audit_log_biz_idx on public.audit_log (business_id, id desc);

alter table public.audit_log enable row level security;

drop policy if exists audit_log_read on public.audit_log;
create policy audit_log_read on public.audit_log
  for select to authenticated
  using (
    public.is_platform_admin()
    or exists (
      select 1 from public.profiles p
       where p.user_id = auth.uid()
         and p.business_id::text = audit_log.business_id
         and p.role::text in ('owner', 'accountant')
         and p.active
    )
  );

revoke insert, update, delete, truncate on public.audit_log from anon, authenticated;
grant select on public.audit_log to authenticated;

create or replace function public.audit_row()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_old jsonb; v_new jsonb; base jsonb;
  d_old jsonb; d_new jsonb;
  v_biz text; v_name text; v_role text; v_label text;
begin
  v_old := case when tg_op <> 'INSERT' then to_jsonb(old) end;
  v_new := case when tg_op <> 'DELETE' then to_jsonb(new) end;
  base  := coalesce(v_new, v_old);

  if tg_op = 'UPDATE' then
    select jsonb_object_agg(e.key, v_old -> e.key), jsonb_object_agg(e.key, e.value)
      into d_old, d_new
      from jsonb_each(v_new) e
     where e.key <> 'updated_at'
       and (v_old -> e.key) is distinct from e.value;
    if d_new is null then
      return null;                    -- nothing really changed
    end if;
    v_old := d_old;
    v_new := d_new;
  end if;

  v_biz   := case when tg_table_name = 'businesses' then base ->> 'id' else base ->> 'business_id' end;
  v_label := coalesce(base ->> 'invoice_no', base ->> 'purchase_no', base ->> 'name',
                      base ->> 'full_name', base ->> 'description', base ->> 'reference');

  select full_name, role::text into v_name, v_role
    from public.profiles where user_id = auth.uid();

  insert into public.audit_log
    (business_id, user_id, user_name, user_role, action, table_name, record_id, label, old_data, new_data)
  values
    (v_biz, auth.uid(), v_name, v_role, tg_op, tg_table_name, base ->> 'id', v_label, v_old, v_new);

  return null;
end;
$$;

-- Attach to the tables that matter (skipped automatically if a table is missing)
do $$
declare t text;
begin
  foreach t in array array['products','sales','purchases','expenses','stock_movements','branches','profiles','businesses']
  loop
    if to_regclass('public.' || t) is not null then
      execute format('drop trigger if exists trg_audit on public.%I', t);
      execute format('create trigger trg_audit after insert or update or delete on public.%I
                      for each row execute function public.audit_row()', t);
    end if;
  end loop;
end;
$$;

commit;

-- ---------------------------------------------------------------------
-- Checks you can run afterwards (one at a time):
--   select invoice_no, tax_rate, created_at from sales order by created_at desc limit 5;
--   select created_at, user_name, action, table_name, label from audit_log order by id desc limit 10;
-- ---------------------------------------------------------------------
