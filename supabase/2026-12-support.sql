-- Support messages: anyone (even without login) can write from the login screen.
-- Only the edge function (service role) reads/writes; RLS on with no policies.
create table if not exists public.support_messages (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  name text not null default '',
  contact text not null default '',
  text text not null,
  user_id uuid,
  login text not null default '',
  ip_hash text not null default '',
  status text not null default 'new' check (status in ('new','done')),
  reply text not null default '',
  replied_at timestamptz
);
create index if not exists support_messages_created_idx on public.support_messages (created_at desc);
create index if not exists support_messages_ip_idx on public.support_messages (ip_hash, created_at desc);
alter table public.support_messages enable row level security;
revoke all on public.support_messages from anon, authenticated;
