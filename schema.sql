-- College Hub schema (run once in Supabase SQL editor)
create table profiles(
  id uuid primary key references auth.users on delete cascade,
  student_id text unique not null, name text not null, phone text,
  role text not null default 'student' check (role in ('student','admin')),
  created_at timestamptz default now());
create table subjects(id bigserial primary key, year int not null check (year between 1 and 5), name text not null, created_at timestamptz default now());
create table posts(
  id bigserial primary key, kind text not null check (kind in ('discussion','summary')),
  year int, subject_id bigint references subjects on delete cascade,
  author_id uuid not null references profiles on delete cascade default auth.uid(), author_name text,
  title text not null, body text, files jsonb not null default '[]',
  status text not null default 'pending' check (status in ('pending','approved')),
  created_at timestamptz default now());
create table comments(
  id bigserial primary key, post_id bigint not null references posts on delete cascade,
  author_id uuid not null references profiles on delete cascade default auth.uid(), author_name text,
  body text, files jsonb not null default '[]',
  status text not null default 'pending' check (status in ('pending','approved')),
  created_at timestamptz default now());
create table invite_codes(code text primary key, created_by uuid, used_by uuid, used_at timestamptz, created_at timestamptz default now());
create table notifications(id bigserial primary key, user_id uuid not null references profiles on delete cascade, text text not null, link text, read boolean default false, created_at timestamptz default now());
create table removed_accounts(student_id text primary key, reason text, removed_at timestamptz default now());

create or replace function is_admin() returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role='admin') $$;

-- signup: build profile; admin only with a valid unused code (code is closed on use)
create or replace function handle_new_user() returns trigger language plpgsql security definer set search_path=public as $$
declare c text := nullif(trim(new.raw_user_meta_data->>'invite_code'),''); r text := 'student';
begin
  if c is not null then
    update invite_codes set used_by=new.id, used_at=now() where code=c and used_by is null;
    if not found then raise exception 'INVALID_CODE'; end if;
    r := 'admin';
  end if;
  insert into profiles(id,student_id,name,phone,role) values(new.id,new.raw_user_meta_data->>'student_id',new.raw_user_meta_data->>'name',new.raw_user_meta_data->>'phone',r);
  delete from removed_accounts where student_id=new.raw_user_meta_data->>'student_id';
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function handle_new_user();

-- posts / comments: force pending unless author is admin; notify admins
create or replace function moderate_row() returns trigger language plpgsql security definer set search_path=public as $$
declare adm boolean; nm text; t text;
begin
  select role='admin', name into adm, nm from profiles where id=new.author_id;
  new.author_name := nm;
  new.status := case when adm then 'approved' else 'pending' end;
  return new;
end $$;
create trigger posts_mod before insert on posts for each row execute function moderate_row();
create trigger comments_mod before insert on comments for each row execute function moderate_row();

create or replace function notify_admins() returns trigger language plpgsql security definer set search_path=public as $$
begin
  if new.status='pending' then
    insert into notifications(user_id,text,link)
    select id, new.author_name || case when tg_table_name='posts' then ' عايز ينشر: ' || new.title else ' كتب تعليق ينتظر المراجعة' end, '#/admin' from profiles where role='admin';
  end if; return new;
end $$;
create trigger posts_notify after insert on posts for each row execute function notify_admins();
create trigger comments_notify after insert on comments for each row execute function notify_admins();

-- admin RPCs
create or replace function new_invite_code() returns text language plpgsql security definer set search_path=public as $$
declare c text := upper(substr(md5(random()::text||clock_timestamp()::text),1,10));
begin if not is_admin() then raise exception 'FORBIDDEN'; end if;
  insert into invite_codes(code,created_by) values(c,auth.uid()); return c; end $$;
create or replace function remove_user(uid uuid, why text) returns void language plpgsql security definer set search_path=public as $$
declare sid text;
begin if not is_admin() then raise exception 'FORBIDDEN'; end if;
  if uid=auth.uid() then raise exception 'SELF'; end if;
  select student_id into sid from profiles where id=uid;
  insert into removed_accounts(student_id,reason) values(sid,why) on conflict (student_id) do update set reason=excluded.reason, removed_at=now();
  delete from auth.users where id=uid; end $$;
create or replace function removed_reason(sid text) returns text language sql security definer set search_path=public as
$$ select reason from removed_accounts where student_id=sid $$;
grant execute on function removed_reason(text) to anon, authenticated;
create view names as select id, name, role from profiles;
grant select on names to authenticated;

alter table profiles enable row level security; alter table subjects enable row level security; alter table posts enable row level security;
alter table comments enable row level security; alter table invite_codes enable row level security; alter table notifications enable row level security; alter table removed_accounts enable row level security;
create policy p_sel on profiles for select to authenticated using (id=auth.uid() or is_admin());
create policy s_sel on subjects for select to authenticated using (true);
create policy s_ins on subjects for insert to authenticated with check (is_admin());
create policy s_del on subjects for delete to authenticated using (is_admin());
create policy po_sel on posts for select to authenticated using (status='approved' or author_id=auth.uid() or is_admin());
create policy po_ins on posts for insert to authenticated with check (author_id=auth.uid());
create policy po_upd on posts for update to authenticated using (is_admin());
create policy po_del on posts for delete to authenticated using (author_id=auth.uid() or is_admin());
create policy c_sel on comments for select to authenticated using (status='approved' or author_id=auth.uid() or is_admin());
create policy c_ins on comments for insert to authenticated with check (author_id=auth.uid());
create policy c_upd on comments for update to authenticated using (is_admin());
create policy c_del on comments for delete to authenticated using (author_id=auth.uid() or is_admin());
create policy i_sel on invite_codes for select to authenticated using (is_admin());
create policy n_sel on notifications for select to authenticated using (user_id=auth.uid());
create policy n_upd on notifications for update to authenticated using (user_id=auth.uid());

-- storage bucket for uploads
insert into storage.buckets(id,name,public,file_size_limit) values('files','files',true,52428800) on conflict do nothing;
create policy f_ins on storage.objects for insert to authenticated with check (bucket_id='files' and (storage.foldername(name))[1]=auth.uid()::text);
create policy f_sel on storage.objects for select to authenticated using (bucket_id='files');
create policy f_del on storage.objects for delete to authenticated using (bucket_id='files' and (owner=auth.uid() or is_admin()));

alter publication supabase_realtime add table notifications;
-- FIRST ADMIN CODE (single use):
-- insert into invite_codes(code) values ('REPLACE-WITH-FIRST-CODE');
