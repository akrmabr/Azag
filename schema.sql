-- ===== قاعدة بيانات وكالة عذق على Supabase =====
-- شغّل هذا الملف كاملاً في: Supabase ← SQL Editor ← New query ← Run

-- 1) الجداول
create table if not exists public.athq_records(
  collection text not null,
  id text not null,
  data jsonb not null,
  created_at timestamptz not null default now(),
  primary key (collection, id));
create index if not exists athq_records_coll on public.athq_records(collection, created_at);

create table if not exists public.athq_staff(
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('مدير','موظف مبيعات','محاسب')));

alter table public.athq_records enable row level security;
alter table public.athq_staff enable row level security;

-- 2) دالة تُرجع صلاحية المستخدم الحالي
create or replace function public.athq_role() returns text
language sql stable security definer set search_path=public as
$$ select role from public.athq_staff where user_id = auth.uid() $$;

-- 3) سياسات الأمان (RLS)
drop policy if exists staff_self on public.athq_staff;
create policy staff_self on public.athq_staff for select to authenticated using (user_id = auth.uid());

-- الزائر: يقرأ المحتوى العام والآراء المقبولة فقط
drop policy if exists pub_read on public.athq_records;
create policy pub_read on public.athq_records for select to anon, authenticated
  using (collection in ('set','dest','pkg','offer','hotel','blog','gal','faq','why')
         or (collection='rev' and data->>'st'='مقبول'));

-- الزائر: يرسل حجزاً أو رسالة أو طلب تأشيرة أو اشتراكاً أو رأياً (معلقاً) فقط، دون قراءة أو تعديل
drop policy if exists pub_insert on public.athq_records;
create policy pub_insert on public.athq_records for insert to anon, authenticated
  with check ((collection in ('book','visa','msg','sub') or (collection='rev' and data->>'st'='معلق'))
              and data->>'id' = id and pg_column_size(data) < 8000);

-- الفريق حسب الصلاحية
drop policy if exists mgr_all on public.athq_records;
create policy mgr_all on public.athq_records for all to authenticated
  using (public.athq_role()='مدير') with check (public.athq_role()='مدير');
drop policy if exists sales_all on public.athq_records;
create policy sales_all on public.athq_records for all to authenticated
  using (public.athq_role()='موظف مبيعات' and collection in ('book','cust','visa','msg','sub','hotel'))
  with check (public.athq_role()='موظف مبيعات' and collection in ('book','cust','visa','msg','sub','hotel'));
drop policy if exists acc_all on public.athq_records;
create policy acc_all on public.athq_records for all to authenticated
  using (public.athq_role()='محاسب' and collection='book')
  with check (public.athq_role()='محاسب' and collection='book');

-- 4) إنشاء سجل عميل تلقائياً عند وصول حجز جديد
create or replace function public.athq_new_customer() returns trigger
language plpgsql security definer set search_path=public as $$
declare v text;
begin
  if new.collection='book' and coalesce(new.data->>'phone','')<>''
     and not exists (select 1 from public.athq_records where collection='cust' and data->>'phone'=new.data->>'phone') then
    v := substr(md5(random()::text || clock_timestamp()::text),1,10);
    insert into public.athq_records(collection,id,data) values
      ('cust',v,jsonb_build_object('id',v,'cr',to_char(now(),'YYYY-MM-DD'),
        'name',new.data->>'name','phone',new.data->>'phone','email',new.data->>'email'));
  end if;
  return new;
end $$;
drop trigger if exists athq_cust on public.athq_records;
create trigger athq_cust after insert on public.athq_records
  for each row execute function public.athq_new_customer();

-- 5) تخزين الصور (قراءة عامة، رفع للمدير فقط)
insert into storage.buckets(id,name,public) values ('athq-media','athq-media',true) on conflict (id) do nothing;
drop policy if exists "athq media read" on storage.objects;
create policy "athq media read" on storage.objects for select using (bucket_id='athq-media');
drop policy if exists "athq media insert" on storage.objects;
create policy "athq media insert" on storage.objects for insert to authenticated
  with check (bucket_id='athq-media' and public.athq_role()='مدير');
drop policy if exists "athq media update" on storage.objects;
create policy "athq media update" on storage.objects for update to authenticated
  using (bucket_id='athq-media' and public.athq_role()='مدير');
drop policy if exists "athq media delete" on storage.objects;
create policy "athq media delete" on storage.objects for delete to authenticated
  using (bucket_id='athq-media' and public.athq_role()='مدير');

-- 6) بعد إنشاء مستخدم من Authentication ← Users، اجعله مديراً (غيّر البريد):
-- insert into public.athq_staff(user_id, role)
--   select id, 'مدير' from auth.users where email = 'YOUR_EMAIL@example.com';
-- الأدوار المتاحة: 'مدير' و 'موظف مبيعات' و 'محاسب'
