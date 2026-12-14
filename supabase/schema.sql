-- Lab Panosu (ELSO Laboratuvar) · haftalık analiz ve cihaz kayıtları
--
-- Erişim modeli
--   * Tablolar "pano" şemasında durur; bu şema API'ye açık değildir, anon rolünün
--     tablolara hiçbir yetkisi yoktur. Veri yalnızca aşağıdaki üç fonksiyonla okunur/yazılır.
--   * Okuma:  public.pano_veri(k)            -> izleme ya da düzenleme anahtarı gerekir
--   * Yazma:  public.analiz_kaydet(k, ...)   -> yalnız düzenleme anahtarı
--             public.cihaz_kaydet(k, ...)    -> yalnız düzenleme anahtarı
--   * Anahtarlar veritabanında SHA-256 özeti olarak tutulur. Anahtarın kendisi yalnızca
--     paylaşım linkinin #k=... kısmında durur (bu kısım sunucuya gönderilmez).

create schema if not exists pano;
revoke all on schema pano from public;

create table if not exists pano.anahtar (
  rol  text primary key check (rol in ('izle', 'duzenle')),
  ozet text not null check (ozet ~ '^[0-9a-f]{64}$'),
  acik text check (rol = 'izle' or acik is null)   -- izleme anahtarı düz tutulur: düzenleyen kişi ekip linkini kopyalayabilsin
);

create table if not exists pano.kisi (
  ad    text primary key check (char_length(ad) between 1 and 40),
  sira  int  not null,
  renk  text not null default '#34495E' check (renk ~ '^#[0-9A-Fa-f]{6}$'),
  aktif boolean not null default true
);

create table if not exists pano.cihaz (
  no    int  primary key check (no between 1 and 20),
  kisa  text not null check (char_length(kisa) between 1 and 20),
  ad    text check (char_length(ad) <= 60),
  aktif boolean not null default true
);

-- kişi × hafta: boş hücre (null) = o iş o hafta takip edilmedi, 0 = o işten çıkan yok
create table if not exists pano.analiz (
  hafta     date not null check (extract(isodow from hafta) = 1),
  kisi      text not null references pano.kisi (ad) on update cascade,
  gun       numeric(3,1) check (gun between 0 and 7),
  mua_e     int check (mua_e between 0 and 9999),
  mua_a     int check (mua_a between 0 and 9999),
  pik_e     int check (pik_e between 0 and 9999),
  pik_a     int check (pik_a between 0 and 9999),
  ekst_e    int check (ekst_e between 0 and 9999),
  ekst_a    int check (ekst_a between 0 and 9999),
  olumlu    int check (olumlu between 0 and 9999),
  revizyon  int check (revizyon between 0 and 9999),
  sure      numeric(5,1) check (sure >= 0 and sure < 1000),
  notu      text check (char_length(notu) <= 1000),
  guncellendi timestamptz not null default now(),
  primary key (hafta, kisi)
);

-- ekip × hafta: cihaz durumu {"1":"+","3":"-"} (+ çalışıyor, - arızalı, yok = bilinmiyor), kalan iş, notlar
create table if not exists pano.cihaz_hafta (
  hafta      date primary key check (extract(isodow from hafta) = 1),
  durum      jsonb not null default '{}'::jsonb check (jsonb_typeof(durum) = 'object'),
  km_e       int check (km_e between 0 and 99999),
  km_a       int check (km_a between 0 and 99999),
  kp_e       int check (kp_e between 0 and 99999),
  kp_a       int check (kp_a between 0 and 99999),
  tm_e       int check (tm_e between 0 and 99999),   -- haftalık toplam muadil (o hafta çalışılması gereken)
  tm_a       int check (tm_a between 0 and 99999),
  cm_e       int check (cm_e between 0 and 99999),   -- çalışılan muadil; boşsa pano kişilerin çıkan muadilini kullanır
  cm_a       int check (cm_a between 0 and 99999),
  cihaz_notu text check (char_length(cihaz_notu) <= 2000),
  is_notu    text check (char_length(is_notu) <= 2000),
  guncellendi timestamptz not null default now()
);

alter table pano.anahtar     enable row level security;
alter table pano.kisi        enable row level security;
alter table pano.cihaz       enable row level security;
alter table pano.analiz      enable row level security;
alter table pano.cihaz_hafta enable row level security;
-- politika yok: tablolara API üzerinden hiç kimse doğrudan erişemez

-- ------------------------------------------------------------------ yardımcılar
create or replace function pano.rol(k text) returns text
language sql stable security definer set search_path = '' as $$
  select a.rol
  from pano.anahtar a
  where k is not null and char_length(k) between 16 and 200
    and a.ozet = encode(sha256(convert_to(k, 'UTF8')), 'hex')
  order by (a.rol = 'duzenle') desc
  limit 1
$$;

create or replace function pano.pzt(d date) returns date
language sql immutable set search_path = '' as $$
  select d - (extract(isodow from d)::int - 1)
$$;

create or replace function pano.tam(v jsonb) returns int
language plpgsql immutable set search_path = '' as $$
begin
  if v is null or v = 'null'::jsonb or v = '""'::jsonb then return null; end if;
  return round((v #>> '{}')::numeric)::int;
exception when others then
  raise exception 'Sayı bekleniyordu: %', v #>> '{}';
end $$;

create or replace function pano.ondalik(v jsonb) returns numeric
language plpgsql immutable set search_path = '' as $$
begin
  if v is null or v = 'null'::jsonb or v = '""'::jsonb then return null; end if;
  return replace(v #>> '{}', ',', '.')::numeric;
exception when others then
  raise exception 'Sayı bekleniyordu: %', v #>> '{}';
end $$;

create or replace function pano.metin(v jsonb) returns text
language sql immutable set search_path = '' as $$
  select nullif(btrim(v #>> '{}'), '')
$$;

-- ------------------------------------------------------------------ okuma
create or replace function public.pano_veri(k text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare r text := pano.rol(k);
begin
  if r is null then
    raise sqlstate 'PT403' using message = 'Geçersiz bağlantı anahtarı';
  end if;
  return jsonb_build_object(
    'rol', r,
    'paylas', case when r = 'duzenle' then (select acik from pano.anahtar where rol = 'izle') end,
    'kisiler', (select coalesce(jsonb_agg(jsonb_build_object('ad', ad, 'renk', renk) order by sira), '[]'::jsonb)
                from pano.kisi where aktif),
    'cihazlar', (select coalesce(jsonb_agg(jsonb_build_object('no', no, 'kisa', kisa, 'ad', ad) order by no), '[]'::jsonb)
                 from pano.cihaz where aktif),
    'analiz', (select coalesce(jsonb_agg(to_jsonb(a) - 'guncellendi' order by a.hafta, a.kisi), '[]'::jsonb) from pano.analiz a),
    'cihaz',  (select coalesce(jsonb_agg(to_jsonb(c) - 'guncellendi' order by c.hafta), '[]'::jsonb) from pano.cihaz_hafta c),
    'son_guncelleme', greatest((select max(guncellendi) from pano.analiz), (select max(guncellendi) from pano.cihaz_hafta))
  );
end $$;

-- ------------------------------------------------------------------ yazma
-- p_satirlar: [{"kisi":"Ad S.","gun":5,"mua_e":3,...}, ...]
-- Gönderilen her kişinin o haftaki satırı silinip yeniden yazılır; hiçbir alanı dolu olmayan kişi atlanır
-- (çalışılan gün tek başına kayıt sayılmaz).
create or replace function public.analiz_kaydet(k text, p_hafta date, p_satirlar jsonb) returns jsonb
language plpgsql volatile security definer set search_path = '' as $$
declare
  h date; s jsonb; n int := 0; sil int;
  alanlar text[] := array['mua_e','mua_a','pik_e','pik_a','ekst_e','ekst_a','olumlu','revizyon','sure','notu'];
begin
  if pano.rol(k) is distinct from 'duzenle' then
    raise sqlstate 'PT403' using message = 'Bu bağlantıyla kayıt yapılamaz';
  end if;
  if p_hafta is null then raise exception 'Hafta seçilmedi'; end if;
  if p_satirlar is null or jsonb_typeof(p_satirlar) <> 'array' or jsonb_array_length(p_satirlar) > 20 then
    raise exception 'Satırlar okunamadı';
  end if;
  h := pano.pzt(p_hafta);

  delete from pano.analiz a
  where a.hafta = h and a.kisi in (select x ->> 'kisi' from jsonb_array_elements(p_satirlar) x);
  get diagnostics sil = row_count;

  for s in select * from jsonb_array_elements(p_satirlar) loop
    if not exists (select 1 from unnest(alanlar) f
                   where pano.metin(s -> f) is not null) then
      continue;
    end if;
    insert into pano.analiz (hafta, kisi, gun, mua_e, mua_a, pik_e, pik_a, ekst_e, ekst_a, olumlu, revizyon, sure, notu)
    values (h, s ->> 'kisi', pano.ondalik(s -> 'gun'),
            pano.tam(s -> 'mua_e'), pano.tam(s -> 'mua_a'), pano.tam(s -> 'pik_e'), pano.tam(s -> 'pik_a'),
            pano.tam(s -> 'ekst_e'), pano.tam(s -> 'ekst_a'), pano.tam(s -> 'olumlu'), pano.tam(s -> 'revizyon'),
            pano.ondalik(s -> 'sure'), left(pano.metin(s -> 'notu'), 1000));
    n := n + 1;
  end loop;
  return jsonb_build_object('hafta', h, 'yazilan', n, 'silinen', sil);
end $$;

-- p_veri: {"durum":{"1":"+","2":"-"},"km_e":10,"km_a":2,"kp_e":3,"kp_a":0,"tm_e":40,"tm_a":8,"cm_e":null,"cm_a":null,"cihaz_notu":"...","is_notu":"..."}
-- Tamamen boş gönderilirse o haftanın kaydı silinir.
create or replace function public.cihaz_kaydet(k text, p_hafta date, p_veri jsonb) returns jsonb
language plpgsql volatile security definer set search_path = '' as $$
declare h date; d jsonb; bos boolean;
begin
  if pano.rol(k) is distinct from 'duzenle' then
    raise sqlstate 'PT403' using message = 'Bu bağlantıyla kayıt yapılamaz';
  end if;
  if p_hafta is null then raise exception 'Hafta seçilmedi'; end if;
  if p_veri is null or jsonb_typeof(p_veri) <> 'object' then raise exception 'Veri okunamadı'; end if;
  h := pano.pzt(p_hafta);
  select coalesce(jsonb_object_agg(e.key, e.value), '{}'::jsonb) into d
  from jsonb_each(coalesce(p_veri -> 'durum', '{}'::jsonb)) e
  where e.key ~ '^[0-9]{1,2}$' and e.value #>> '{}' in ('+', '-');
  bos := d = '{}'::jsonb and pano.tam(p_veri -> 'km_e') is null and pano.tam(p_veri -> 'km_a') is null
         and pano.tam(p_veri -> 'kp_e') is null and pano.tam(p_veri -> 'kp_a') is null
         and pano.tam(p_veri -> 'tm_e') is null and pano.tam(p_veri -> 'tm_a') is null
         and pano.tam(p_veri -> 'cm_e') is null and pano.tam(p_veri -> 'cm_a') is null
         and pano.metin(p_veri -> 'cihaz_notu') is null and pano.metin(p_veri -> 'is_notu') is null;
  if bos then
    delete from pano.cihaz_hafta where hafta = h;
    return jsonb_build_object('hafta', h, 'silindi', true);
  end if;
  insert into pano.cihaz_hafta as c (hafta, durum, km_e, km_a, kp_e, kp_a, tm_e, tm_a, cm_e, cm_a, cihaz_notu, is_notu, guncellendi)
  values (h, d, pano.tam(p_veri -> 'km_e'), pano.tam(p_veri -> 'km_a'), pano.tam(p_veri -> 'kp_e'), pano.tam(p_veri -> 'kp_a'),
          pano.tam(p_veri -> 'tm_e'), pano.tam(p_veri -> 'tm_a'), pano.tam(p_veri -> 'cm_e'), pano.tam(p_veri -> 'cm_a'),
          left(pano.metin(p_veri -> 'cihaz_notu'), 2000), left(pano.metin(p_veri -> 'is_notu'), 2000), now())
  on conflict (hafta) do update set
    durum = excluded.durum, km_e = excluded.km_e, km_a = excluded.km_a, kp_e = excluded.kp_e, kp_a = excluded.kp_a,
    -- eski sürüm sayfa bu alanları göndermezse mevcut değer korunur
    tm_e = case when p_veri ? 'tm_e' then excluded.tm_e else c.tm_e end,
    tm_a = case when p_veri ? 'tm_a' then excluded.tm_a else c.tm_a end,
    cm_e = case when p_veri ? 'cm_e' then excluded.cm_e else c.cm_e end,
    cm_a = case when p_veri ? 'cm_a' then excluded.cm_a else c.cm_a end,
    cihaz_notu = excluded.cihaz_notu, is_notu = excluded.is_notu, guncellendi = now();
  return jsonb_build_object('hafta', h, 'silindi', false);
end $$;

-- ------------------------------------------------------------------ yetkiler
revoke all on all tables in schema pano from public, anon, authenticated;
revoke all on all functions in schema pano from public, anon, authenticated;
revoke all on schema pano from anon, authenticated;
revoke all on function public.pano_veri(text) from public;
revoke all on function public.analiz_kaydet(text, date, jsonb) from public;
revoke all on function public.cihaz_kaydet(text, date, jsonb) from public;
grant execute on function public.pano_veri(text) to anon, authenticated;
grant execute on function public.analiz_kaydet(text, date, jsonb) to anon, authenticated;
grant execute on function public.cihaz_kaydet(text, date, jsonb) to anon, authenticated;

-- Kişiler ve cihazlar (pano.kisi, pano.cihaz) ile mevcut kayıtlar, depo dışında tutulan ayrı bir başlangıç betiğiyle yüklenir.
