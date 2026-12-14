# Lab Panosu

ELSO Laboratuvar için haftalık iş takibi: muadil (haftalık toplam ve çalışılan), pik çakıştırma, ekstraksiyon, kalan iş ve cihaz durumu, esans / aroma ayrımlı. Excel'deki Lab Panosu'nun web hâli: **Pano**, **Kişi Karnesi**, **Lab Durumu** ve yalnız düzenleme linkiyle görünen **Veri Girişi**.

## Erişim

- Pano yalnızca bağlantıyla açılır. Linkin sonundaki `#k=…` kısmı anahtardır; bu kısım sunucuya gönderilmez, tarayıcıda kalır.
- **Ekip linki** panoyu gösterir, veri girişini göstermez.
- **Düzenleme linki** Veri Girişi sekmesini açar. Bu link paylaşılmamalıdır.
- Veri Supabase'de (AB, Frankfurt) tutulur. Tablolar API'ye açık değildir; okuma ve yazma yalnızca `supabase/schema.sql` içindeki üç fonksiyonla, doğru anahtarla yapılır. Anahtarlar veritabanında SHA-256 özeti olarak durur.
- `index.html` içindeki anahtar Supabase'in yayınlanabilir (publishable) anahtarıdır ve herkese açık olacak şekilde tasarlanmıştır. Tek başına hiçbir veriye erişim vermez.

## Dosyalar

- `index.html` — sayfanın tamamı
- `lib/` — Chart.js 4.4.1 ve chartjs-plugin-datalabels 2.2.0 (MIT)
- `supabase/schema.sql` — tablolar, erişim fonksiyonları ve yetkiler

Irmak tarafından Claude Opus 5.5 (Anthropic) ile hazırlandı, Aralık 2026.
