# Mini Repeater

**Mini Repeater** adalah perangkat lunak HTTP reverse proxy dan request manipulation tool sederhana yang dirancang khusus untuk pembelajaran keamanan siber (khususnya materi IDOR dan manipulasi request web/API).

Tool ini menyediakan alternatif ringan pengganti Burp Suite untuk tingkat pemula/SMK, **tanpa memerlukan instalasi sertifikat CA HTTPS** karena beroperasi dalam mode reverse proxy HTTP.

---

## Fitur Utama

1. **Reverse Proxy Otomatis (Tanpa Setup Sertifikat)**:
   - Terhubung secara otomatis ke target lab (`http://127.0.0.1:9000`) saat aplikasi dijalankan.
   - Browser cukup mengakses `http://localhost:8081` dan semua lalu lintas HTTP akan otomatis terekam dan diteruskan ke target.
2. **Dukungan Ganda: Desktop GUI + Web Console**:
   - **Desktop GUI (Tkinter):** Tampilan jendela desktop interaktif dengan tema dark mode.
   - **Web Console (Browser):** Dapat dibuka langsung lewat browser di `http://127.0.0.1:8081/__repeater` (sangat berguna bila dijalankan di VPS, Docker, SSH, atau headless tanpa desktop X11).
3. **HTTP History & Inspector**:
   - Merekam setiap request dan response secara berurutan.
   - Tampilan raw request dan response lengkap beserta status code, header, dan waktu eksekusi.
4. **Repeater**:
   - Salin request dari History ke tab Repeater dengan satu klik.
   - Edit HTTP method (GET, POST, PUT, DELETE), path URL, header (seperti `X-User-Id`), cookie, dan body JSON.
   - Kirim ulang request berkali-kali untuk menganalisis respons server secara instan.
5. **Intercept**:
   - Tahan request dari browser sebelum dikirim ke server.
   - Edit request saat itu juga, lalu klik **Forward** atau **Drop**.
6. **Floating Shortcut**:
   - Setiap halaman web yang dibuka melalui proxy menyertakan tombol pintasan melayang di pojok kanan bawah (`🛠️ Mini Repeater`) untuk membuka console dalam 1 klik.

---

## Kebutuhan Sistem

- Python 3.8+
- Library GUI opsional: `python3-tk` (jika menggunakan Desktop GUI)
- Python packages:
  ```bash
  pip install -r requirements.txt
  ```

---

## Cara Penggunaan

1. **Menjalankan Aplikasi (Mode Otomatis / Desktop GUI)**:
   ```bash
   python3 mini_repeater.py
   ```
   *Mini Repeater akan langsung aktif di port 8081 dan terhubung ke target 9000.*

2. **Menjalankan di Server / Headless (Tanpa GUI)**:
   ```bash
   python3 mini_repeater.py --headless
   ```
   *Buka browser ke `http://127.0.0.1:8081/__repeater` untuk menggunakan Web Console.*

3. **Mulai Browsing Melalui Proxy**:
   - Buka browser dan arahkan ke `http://127.0.0.1:8081`.
   - Lakukan aktivitas seperti login atau membuka invoice/pesanan.

4. **Manipulasi di Repeater**:
   - Buka tab **History**, pilih request yang ingin diuji, klik **Kirim ke Repeater**.
   - Beralih ke tab **Repeater**, modifikasi parameter yang dicurigai (misal: ID pada path, header identitas `X-User-Id`, atau payload body JSON), lalu klik **Send Request**.

---

## Catatan Etika

Tool ini dibuat untuk tujuan edukasi dan pelatihan keamanan siber berizin di lingkungan lab. Dilarang keras menggunakan tool ini terhadap sistem milik pihak lain tanpa izin tertulis resmi.
