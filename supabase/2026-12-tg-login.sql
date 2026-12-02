-- "Telegram orqali kirish": the app asks for a one-time nonce, the bot confirms it, the app polls for a session.
create table if not exists public.tg_login_requests (
  nonce text primary key,
  created_at timestamptz not null default now(),
  chat_id text,
  confirmed_at timestamptz,
  used_at timestamptz
);
create index if not exists tg_login_requests_created_idx on public.tg_login_requests (created_at);
alter table public.tg_login_requests enable row level security;
revoke all on public.tg_login_requests from anon, authenticated;
