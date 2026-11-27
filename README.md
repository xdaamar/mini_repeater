# Mini Repeater

**Mini Repeater** adalah perangkat lunak HTTP reverse proxy dan request manipulation tool sederhana yang dirancang khusus untuk pembelajaran keamanan siber (khususnya materi IDOR dan manipulasi request web/API).

Tool ini menyediakan alternatif ringan pengganti Burp Suite untuk tingkat pemula/SMK, **tanpa memerlukan instalasi sertifikat CA HTTPS** karena beroperasi dalam mode reverse proxy HTTP.

---

## Fitur Utama

1. **Reverse Proxy (Tanpa Setup Sertifikat)**:
   - Cukup masukkan alamat web target (misal `http://127.0.0.1:9000`).
   - Browser cukup mengakses `http://localhost:8081` dan semua lalu lintas HTTP akan otomatis terekam dan diteruskan ke target.
2. **HTTP History & Inspector**:
   - Merekam setiap request dan response secara berurutan.
   - Tampilan raw request dan response lengkap beserta status code, header, dan waktu eksekusi.
3. **Repeater**:
   - Salin request dari History ke tab Repeater dengan satu klik.
   - Edit HTTP method (GET, POST, PUT, DELETE), path URL, header (seperti `X-User-Id`), cookie, dan body JSON.
   - Kirim ulang request berkali-kali untuk menganalisis respons server.
4. **Intercept**:
   - Tahan request dari browser sebelum dikirim ke server.
   - Edit request saat itu juga, lalu klik **Forward** atau **Drop**.
5. **Ekspor Bukti Temuan (Export JSON)**:
   - Simpan riwayat request & response ke file JSON untuk bukti laporan vulnerability assessment / bug bounty.

---

## Kebutuhan Sistem

- Python 3.8+
- Library GUI: `python3-tk` (bawaan Kali Linux / Debian / Ubuntu)
- Python packages:
  ```bash
  pip install -r requirements.txt
  ```

---

## Cara Penggunaan

1. **Menjalankan Aplikasi**:
   ```bash
   python3 mini_repeater.py
   ```
2. **Menghubungkan ke Target**:
   - Pada kolom **Target URL**, masukkan alamat aplikasi target (contoh: `http://127.0.0.1:9000`).
   - Klik tombol **Connect**. Status akan berubah menjadi aktif di port `8081`.
3. **Mulai Browsing**:
   - Buka browser dan arahkan ke `http://127.0.0.1:8081`.
   - Lakukan aktivitas seperti login atau membuka halaman pesanan.
4. **Manipulasi di Repeater**:
   - Buka tab **History**, pilih request yang ingin diuji, klik **Kirim ke Repeater**.
   - Beralih ke tab **Repeater**, modifikasi parameter yang dicurigai (misal: ID pada path, header identitas, atau payload body), lalu klik **Send**.

---

## Catatan Etika

Tool ini dibuat untuk tujuan edukasi dan pelatihan keamanan siber berizin di lingkungan lab. Dilarang keras menggunakan tool ini terhadap sistem milik pihak lain tanpa izin tertulis resmi.
