# Produk dan Jumlah Suara SSK ke-26 JKT48 (2024)

Sumber:
- [Pengumuman mengenai Pemilihan Member Single ke-26 JKT48](https://jkt48.com/news/pengumuman-mengenai-pemilihan-member-single-ke26-jkt48)
- [Wikipedia: Pemilihan Member Single ke-26 JKT48](https://id.wikipedia.org/wiki/Pemilihan_Member_Single_ke-26_JKT48) (produk tambahan)

## Dari pengumuman resmi

| Produk | Jumlah Suara | Keterangan |
|---|:---:|---|
| Keanggotaan JKT48 Official Fans Club | 1 | Hanya berlaku 1x per akun |
| JKT48 Theater Show | 1 | Per tiket |
| Digital Photobook dengan bonus Video Call edisi September, Oktober, November 2024 | 4 | Per item |
| Digital Photobook tanpa bonus Video Call edisi September, Oktober, November 2024 | 10 | Per item, berlaku kelipatan |
| Photocard Personal Meet and Greet "Road to Sousenkyo 2024" | 2 | Per item |
| 2-Shot "Road to Sousenkyo 2024" | 4 | Per tiket |
| Digital Wallpaper edisi "Sousenkyo 2024" | 4 | Per item, berlaku kelipatan |
| JKT48 Official Merchandise di JKT48 Theater fX Sudirman | 1 | Untuk pembelian minimal Rp250.000, tidak berlaku kelipatan |

## Tambahan dari Wikipedia

| Produk | Jumlah Suara | Keterangan |
|---|:---:|---|
| Jersey Erigo x JKT48 "The Path to Victory Vol.6" | 10 | Per item, berlaku kelipatan |
| Tiket konser *Wonderland* (Loket), kategori 1–8 | 240 / 100 / 75 / 50 / 40 / 30 / 15 / 10 | Per tiket |
| Paket Chatime x JKT48 (aplikasi F&B ID) | 2 | Per paket (2 large cup) |
| Chatime Support Oshi JKT48 (aplikasi F&B ID) | 2 atau 5 (4 atau 10 saat promo Pilkada 27 Nov 2024) | Per bundle / per large cup |

## Desain: token pecahan (seperti uang koin)

- Bobot yang muncul: $\{1, 2, 4, 5, 10, 15, 30, 40, 50, 75, 100, 240\}$.
- Otoritas registrasi memakai **7 pecahan** $D = \{1, 2, 5, 10, 20, 50, 100\}$, satu pasangan kunci RSA per pecahan.
- Kode dengan bobot $w$ ditukar dengan beberapa token yang nilainya berjumlah $w$ (dekomposisi greedy, optimal karena seri 1-2-5 kanonik):

| Bobot | Token |
|---:|---|
| 1 | 1 |
| 2 | 2 |
| 4 | 2 + 2 |
| 5 | 5 |
| 10 | 10 |
| 15 | 10 + 5 |
| 30 | 20 + 10 |
| 40 | 20 + 20 |
| 50 | 50 |
| 75 | 50 + 20 + 5 |
| 100 | 100 |
| 240 | 100 + 100 + 20 + 20 |

- Maksimal 4 token per kode.
- Setiap token menjadi satu surat suara terpisah, dan anonymity set dihitung per pecahan, bukan per produk.
- Batasan per produk (fan club 1x per akun, merchandise tanpa kelipatan) ditegakkan saat penerbitan kode oleh penyelenggara, di luar cakupan skema.
- Catatan analisis: token dari kode yang sama sebaiknya tidak dikirim bersamaan, karena kombinasi 100+100+20+20 yang masuk berdekatan bisa dikenali lewat waktu (timing).
