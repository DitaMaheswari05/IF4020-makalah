# Implementasi Skema E-Voting SSK

Implementasi Python (hanya pustaka standar) untuk skema pada makalah: token suara
berpecahan dengan tanda tangan buta RSA, surat suara terenkripsi Paillier, dan bukti
tanpa pengetahuan untuk validitas surat suara.

Membutuhkan Python 3.10+. Semua perintah dijalankan dari folder ini.

| Perintah | Isi |
|---|---|
| `python -m unittest discover -s tests` | tes otomatis (kunci 512 bit, beberapa detik) |
| `python demo.py` | contoh pemilihan 5 member, 6 penggemar, beserta percobaan serangan (kunci 2048 bit) |
| `python benchmark.py` | evaluasi kinerja, hasil ke `hasil/benchmark.json` (beberapa menit) |

## Struktur

| Modul | Isi |
|---|---|
| `evote/primes.py` | Miller-Rabin, pembangkitan prima |
| `evote/rsa_blind.py` | RSA, full-domain hash, blind/sign/unblind/verify |
| `evote/paillier.py` | Paillier (g = n+1), penjumlahan homomorfik, pemulihan pembuka |
| `evote/zkp.py` | bukti pangkat ke-n, bukti OR (0 atau k), bukti surat suara |
| `evote/denominations.py` | pecahan {1, 2, 5, 10, 20, 50, 100} dan pemecahan greedy |
| `evote/system.py` | `VotingSystem` (penyelenggara), `Fan` (klien), verifikasi publik |

Kode ini untuk keperluan makalah, bukan untuk produksi: tidak ada proteksi timing side-channel
dan kanal anonim hanya diasumsikan.
