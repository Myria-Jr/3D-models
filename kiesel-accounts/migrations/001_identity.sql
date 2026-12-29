create table users (
  id bigint generated always as identity primary key,
  public_id uuid not null unique,
  email text not null,
  email_normalized text not null unique,
  display_name text not null,
  password_hash text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table sessions (
  id bigint generated always as identity primary key,
  user_id bigint not null references users(id) on delete cascade,
  token_hash text not null unique,
  csrf_token text not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create index sessions_user_id_idx on sessions (user_id);
create index sessions_expires_at_idx on sessions (expires_at);

create table oauth_clients (
  id text primary key,
  name text not null,
  secret_hash text,
  redirect_uris jsonb not null,
  first_party boolean not null default false,
  created_at timestamptz not null default now()
);

create table oauth_codes (
  id bigint generated always as identity primary key,
  code_hash text not null unique,
  client_id text not null references oauth_clients(id) on delete cascade,
  user_id bigint not null references users(id) on delete cascade,
  redirect_uri text not null,
  code_challenge text not null,
  scope text not null,
  expires_at timestamptz not null,
  consumed_at timestamptz
);

create index oauth_codes_client_id_idx on oauth_codes (client_id);
create index oauth_codes_user_id_idx on oauth_codes (user_id);

create table oauth_tokens (
  id bigint generated always as identity primary key,
  access_hash text not null unique,
  refresh_hash text unique,
  client_id text not null references oauth_clients(id) on delete cascade,
  user_id bigint not null references users(id) on delete cascade,
  scope text not null,
  expires_at timestamptz not null,
  refresh_expires_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index oauth_tokens_client_id_idx on oauth_tokens (client_id);
create index oauth_tokens_user_id_idx on oauth_tokens (user_id);

create table oauth_consents (
  user_id bigint not null references users(id) on delete cascade,
  client_id text not null references oauth_clients(id) on delete cascade,
  scope text not null,
  created_at timestamptz not null default now(),
  primary key (user_id, client_id)
);

create index oauth_consents_client_id_idx on oauth_consents (client_id);

create table login_attempts (
  id bigint generated always as identity primary key,
  email_normalized text not null,
  attempted_at timestamptz not null default now(),
  succeeded boolean not null
);

create index login_attempts_email_time_idx on login_attempts (email_normalized, attempted_at desc);
