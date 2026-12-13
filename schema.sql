create table if not exists products(
  id bigint generated always as identity primary key,
  name text not null, description text default '', price numeric(12,2) not null default 0,
  unit text default 'unidade', category text default 'Outros materiais',
  stock integer default 0, active boolean default true, image text default '');
create table if not exists users(
  id bigint generated always as identity primary key,
  username text unique not null, hash text not null, role text default 'staff');
create table if not exists sessions(token text primary key, user_id bigint references users(id) on delete cascade, expires bigint);
create table if not exists attempts(ip text, at bigint);
alter table products enable row level security;
alter table users enable row level security;
alter table sessions enable row level security;
alter table attempts enable row level security;
