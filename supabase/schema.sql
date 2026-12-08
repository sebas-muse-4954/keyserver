-- Keyserver Supabase schema (proyecto keyserver)
-- Server accesses via service_role (bypasses RLS). Enable RLS and add NO public policies:
-- anon/authenticated keys get no access; only the server (service_role) reads/writes.
-- OJO: las tablas creadas por SQL Editor NO heredan permisos: hay que dar GRANT
-- explícito a service_role (sin esto PostgREST devuelve 42501 permission denied).
create table if not exists public.keys (
  key text primary key,
  active boolean not null default true,
  expires bigint not null,
  device_id text,
  banned boolean not null default false,
  created_at bigint not null
);
create table if not exists public.devices (
  device_id text primary key,
  banned boolean not null default false,
  reason text,
  first_seen bigint not null,
  last_seen bigint not null
);
create table if not exists public.reports (
  id bigint generated always as identity primary key,
  device_id text,
  reason text,
  details text,
  created_at bigint not null
);
alter table public.keys enable row level security;
alter table public.devices enable row level security;
alter table public.reports enable row level security;
alter table public.devices add column if not exists name text;
grant all on public.keys to service_role;
grant all on public.devices to service_role;
grant all on public.reports to service_role;
-- La key de prueba FPQ4ALEA6B NO se siembra aquí: se crea vía /api/admin/create
-- con key explícita (ver seed.js) para que quede con 30 días frescos.
