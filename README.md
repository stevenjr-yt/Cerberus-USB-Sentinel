<div align="center">
  <img src="cerberus_icon.png" alt="Cerberus - USB Sentinel" width="132" />
  <h1>Cerberus - USB Sentinel</h1>
  <p><strong>Native Windows 64-bit USB Endpoint Gatekeeper &amp; Hard Lockdown Engine</strong><br/>
  <em>by SteVenJr Studio &middot; Kelompok 03 Keamanan Siber</em></p>

  <p>
    <img src="https://img.shields.io/badge/Version-3.5.8-0ea5e9?style=for-the-badge" alt="Version 3.5.8" />
    <img src="https://img.shields.io/badge/HAKI%20DJKI-EC002026286521-10b981?style=for-the-badge" alt="HAKI DJKI EC002026286521" />
    <img src="https://img.shields.io/badge/Go-1.23%20(Garble%20Protected)-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.23" />
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows 64-bit" />
    <img src="https://img.shields.io/badge/Copyright-All%20Rights%20Reserved-ef4444?style=for-the-badge" alt="All Rights Reserved" />
  </p>
</div>

---

## Pencatatan Hak Cipta Resmi (HAKI DJKI)

> **Terdaftar Resmi di Direktorat Jenderal Kekayaan Intelektual (DJKI) Kemenkumham RI**
> - **Nomor Permohonan / Pencatatan:** `EC002026286521`
> - **Judul Ciptaan:** Cerberus - USB Sentinel
> - **Jenis Ciptaan:** Program Komputer
> - **Pencipta / Pemegang Hak:** Steven Erlinto (Bandar Lampung, Indonesia)
> - **Tanggal Pertama Kali Diumumkan:** 19 Desember 2026
> - **Status:** All Rights Reserved (Dilindungi UU No. 28 Tahun 2014 tentang Hak Cipta). Dilarang menyalin, mendistribusikan ulang, atau merekayasa balik (*reverse engineering*) tanpa izin tertulis pencipta.

---

## Download Aplikasi (v3.5.8 — Siap Pakai)

| Platform | File | Ukuran | Link Download Langsung |
| :--- | :--- | :---: | :--- |
| **Windows 10/11 (64-bit)** | `Cerberus.exe` | 6.6 MB | [![Download Windows](https://img.shields.io/badge/Download-Cerberus.exe-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/stevenjr-yt/Cerberus-USB-Sentinel/raw/main/releases/Cerberus.exe) |
| **Linux (Debian/Ubuntu/Kali `.deb`)** | `cerberus-usb-sentinel_3.5.8_amd64.deb` | 2.2 MB | [![Download Linux .deb](https://img.shields.io/badge/Download-Cerberus%20.DEB-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/stevenjr-yt/Cerberus-USB-Sentinel/raw/main/releases/cerberus-usb-sentinel_3.5.8_amd64.deb) |
| **Android Mobile (APK)** | `Cerberus_Mobile.apk` | 97 KB | [![Download Android APK](https://img.shields.io/badge/Download-Cerberus__Mobile.apk-3DDC84?style=for-the-badge&logo=android&logoColor=white)](https://github.com/stevenjr-yt/Cerberus-USB-Sentinel/raw/main/releases/Cerberus_Mobile.apk) |

> **Catatan Instalasi:**
> - **Windows:** Klik 2x `Cerberus.exe` (dashboard terbuka otomatis di `http://127.0.0.1:5050`, tetap aktif di latar belakang meski jendela ditutup).
> - **Linux (`.deb`):** Install dengan `sudo dpkg -i cerberus-usb-sentinel_3.5.8_amd64.deb`, lalu buka **Cerberus - USB Sentinel** langsung dari Menu Aplikasi.
> - **Android:** Install `Cerberus_Mobile.apk`, lalu klik **"1. Beri Izin Akses Semua File"** sebelum menekan **Scan**.

---

## Ringkasan Proyek

**Cerberus - USB Sentinel v3.5.8** adalah agen keamanan *endpoint* mandiri (`Cerberus.exe`, dikompilasi dengan proteksi biner `garble -literals -tiny -trimpath`) untuk Windows 10/11 64-bit berbasis **Go + Win32 / GDI32 / WinMM / WinRT API**. Aplikasi ini memadukan:
1. **USB Endpoint Gatekeeper & Hard Lockdown:** Memantau port USB real-time, membedakan HP asli vs flashdisk penyimpanan, memindai isi media dengan **3-Layer Hybrid Content Inspector**, mengunci total layar/keyboard/mouse/shutdown saat ancaman USB terdeteksi, serta **auto-capture kamera** khusus saat flashdisk berbahaya dicolok lalu mengirim foto + telemetri via `https://cerberus-warelay.cysecdarmajaya.my.id/wa-alert` (Website resmi: [`https://cerberus.cysecdarmajaya.my.id`](https://cerberus.cysecdarmajaya.my.id)).
2. **Full PC / Laptop Malware Scanner & Quarantine (Baru di v3.5.8):** Memindai seluruh file di folder laptop/PC (`Downloads`, `Desktop`, `Documents`, atau folder kustom) serta mengkarantina atau membersihkan file malware/berbahaya secara langsung.
3. **Real-Time Local File Watcher (Baru di v3.5.8):** Memantau file baru yang tiba-tiba masuk ke laptop/PC secara otomatis dan langsung mengirim **alert WhatsApp** ke admin (tanpa mengaktifkan kamera, karena kamera khusus untuk deteksi colok USB).

---

## Mengapa Cerberus Berbeda? (Native OS Lockdown vs Scanner / Script Biasa)

| Aspek Teknis | **Cerberus v3.5.8 (Native Engine)** | Scanner / Script Guard Biasa |
| :--- | :--- | :--- |
| **Runtime & Instalasi** | **Zero-Script Standalone Binary** (Go 1.23 + `garble` protected PE32+ / `.deb` / `.apk`). Tidak butuh `.bat`, Python, atau bridge lokal tambahan. | Bergantung pada file `.bat`, interpreter Python, atau bridge lokal tambahan. |
| **Respon Ancaman** | **Active Win32 Hard Lockdown** — layar penuh `HWND_TOPMOST`, blokir keyboard/mouse (`WH_KEYBOARD_LL`/`WH_MOUSE_LL`) secara instan. | Pasif — hanya memindai folder dan menampilkan pop-up alert atau log dashboard. |
| **Proteksi Anti-Tamper** | **True Anti-Shutdown & Anti-Sleep** — pelaku tidak dapat mematikan/restart paksa perangkat sebelum USB dicabut (lepas otomatis `< 0,5s`). | Mudah dimatikan lewat Task Manager, menutup terminal, atau shutdown langsung. |
| **Deterrence & Forensik** | **Sirine Klaxon 44.1 kHz + Volume Lock 100%** (anti-mute) + **Silent Webcam Capture 2-Tier** + Alert WA telemetri real-time. | Tidak memiliki sirine anti-mute maupun penangkapan bukti kamera otomatis. |
| **Inspeksi Media USB** | **3-Layer Hybrid + Zero-Write** — cek ekstensi OS, isi skrip, dan *magic bytes* `MZ/PE` + pemisahan HP asli vs flashdisk `USBSTOR`. | Umumnya hanya membaca nama/ekstensi file atau memindai folder MTP secara generik. |
| **Legalitas & HKI** | **Terdaftar Resmi HKI DJKI** Kemenkum RI (`EC002026286521`) atas nama **Steven Erlinto**. | — |

> ### Companion Attack Simulation Repository (Media Uji USB Stuxnet)
> Untuk menguji pertahanan Cerberus secara langsung dalam skenario air-gap USB attack (Skenario 1 Tanpa Proteksi vs Skenario 2 Dengan Cerberus Aktif), gunakan repositori simulasi USB pendamping milik kelompok kami di sini:
>
> **[![STUXNET-DEMO-AIRGAP-VIA-USB-Drive](https://img.shields.io/badge/GitHub-STUXNET--DEMO--AIRGAP--VIA--USB--Drive-dc2626?style=for-the-badge&logo=github)](https://github.com/stevenjr-yt/STUXNET-DEMO-AIRGAP-VIA-USB-Drive)**
>
> Link Repo USB Demo: [`https://github.com/stevenjr-yt/STUXNET-DEMO-AIRGAP-VIA-USB-Drive`](https://github.com/stevenjr-yt/STUXNET-DEMO-AIRGAP-VIA-USB-Drive)

---

## Tangkapan Layar Aktual (Real Captures)

### 1. Splash Screen (`by SteVenJr Studio`)
![Cerberus Splash Screen](docs/images/splash.png)

### 2. Dashboard Mode Aman (Hijau)
![Cerberus Dashboard Safe](docs/images/dashboard-safe.png)

### 3. Peringatan Darurat Hard Lockdown (Merah)
![Cerberus Hard Lockdown Alert](docs/images/lockdown-alert.png)

---

## Fitur Utama v3.0

| Modul | Mekanisme Teknis |
| :--- | :--- |
| **3-Layer Hybrid Inspector** | **Lapis 1:** Ekstensi eksekusi OS berisiko tinggi (`.exe`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.scr`, `.hta`, `.lnk`, `autorun.inf`) + pembacaan konteks isi.<br>**Lapis 2:** Deep Content Inspection pada `.js`, `.py`, `.jar` (via `archive/zip`), `.sh`, `.php` sehingga file tugas/web normal **lolos tanpa false positive**.<br>**Lapis 3:** Deteksi *magic bytes* Windows PE (`MZ` + offset `0x3C` `PE\0\0`) untuk menangkap `.exe` yang menyamar menjadi `.pdf`, `.jpg`, `.txt`, atau `.docx`. |
| **Total Win32 Hard Lockdown** | Thread OS terkunci (`runtime.LockOSThread`) menjalankan jendela GDI layar-penuh `HWND_TOPMOST` (menutup seluruh monitor & taskbar), `WH_KEYBOARD_LL` (memblokir semua tombol fisik termasuk `Alt+Tab`, `Alt+F4`, `Win`, `Volume Down/Mute` sambil tetap meloloskan `VK_VOLUME_UP` ber-flag `LLKHF_INJECTED`), dan `WH_MOUSE_LL` + `ClipCursor`. |
| **True Windows Anti-Shutdown** | `SetProcessShutdownParameters(0x4FF)` + `ShutdownBlockReasonCreate` + `WM_QUERYENDSESSION = 0` + `shutdown /a` periodik + `SetThreadExecutionState` (anti-sleep) selama flashdisk berbahaya masih tercolok. Kunci otomatis lepas dalam `< 0,5 detik` setelah flashdisk dicabut lewat pengecekan native `GetVolumeInformationW` tiap `350ms`. |
| **Auto-Capture Kamera (2-Tier)** | **Tier 1:** Native Windows 10/11 WinRT `Windows.Media.Capture.MediaCapture` (mode Video saja, langsung `Dispose()` setelah jepret).<br>**Tier 2:** Fallback pure Win32 `avicap32.dll` (6-frame exposure warmup, `WM_CAP_SAVEDIBW`) + konverter DIB BMP ke JPEG murni Go (`bmp_decode.go`). |
| **Sirine Klaxon & Volume 100%** | Sintesis DSP WAV 44.1 kHz 16-bit PCM (520 Hz &harr; 1180 Hz, harmonisa 1–3) diputar `PlaySoundW(SND_LOOP)` + goroutine pengunci volume 100% tiap 250ms. |
| **Anti-Spoofing HP vs USB** | Memisahkan HP asli (`Win32_PnPEntity` non-`USBSTOR`: WPD/MTP/Apple/ADB/RNDIS) sebagai `PHONE_SAFE` tanpa alarm, sementara flashdisk `USBSTOR` yang memakai nama HP (`iPhone`, `Samsung`, `Android`, dll.) ditandai `SPOOFED_USB` dan masuk Hard Lockdown. |
| **Anti-Duplikat WA 3 Lapis** | Menggabungkan seluruh partisi per disk fisik (termasuk Ventoy + `VTOYEFI`), cooldown klien 20 detik per Serial & huruf Drive (`claimAlertSlot`), dan cache idempotensi 30 detik di server relay (`relay/cerberus_wa_relay.py`). |
| **Zero-Write ke USB** | State JSON dan hasil foto disimpan di `%AppData%\Cerberus\` pada drive lokal, tidak pernah menulis atau menghapus file pada flashdisk target (`FILE DI DALAM FLASHDISK TIDAK AKAN DIEKSEKUSI`). |

---

## Arsitektur Sistem

```mermaid
flowchart LR
    USB["Port USB Windows"] --> DET["detectUSBDevices()<br/>USBSTOR vs HP + Dedup Partisi"]
    DET --> SCAN["3-Layer Hybrid Inspector<br/>L1 Ext | L2 Isi .js/.py/.jar | L3 MZ/PE"]
    SCAN -->|"HP Asli / Bersih"| SAFE["Banner Hijau<br/>SISTEM AMAN"]
    SCAN -->|"Ancaman / SPOOFED_USB"| LOCK["lockdown_windows.go<br/>Fullscreen Shield + Input & Anti-Shutdown"]
    SCAN -->|"Ancaman / SPOOFED_USB"| SIREN["usb_windows.go<br/>Klaxon WAV + Volume Lock 250ms"]
    SCAN -->|"Ancaman / SPOOFED_USB"| CAM["webcam_windows.go<br/>WinRT MediaCapture + avicap32"]
    CAM --> RELAY["relay/cerberus_wa_relay.py<br/>Auth X-EDR-Key + Dedup 30s"]
    RELAY --> WA["WhatsApp Bot (Baileys)<br/>1 Pesan Foto + Telemetri Laptop"]
```

---

## Struktur Repositori

```text
Cerberus-USB-Sentinel/
├── main.go                       # Core agent, 3-Layer Inspector, dedup guard, REST API & monitor loop
├── lockdown_windows.go           # Win32 GDI Fullscreen Lock Shield, WH_KEYBOARD_LL/WH_MOUSE_LL & Anti-Shutdown
├── webcam_windows.go             # 2-Tier Silent Webcam Capture (WinRT MediaCapture + Win32 avicap32.dll)
├── bmp_decode.go                 # Pure-Go 24/32-bit DIB BMP to JPEG converter
├── usb_windows.go                # Multi-partition USB detector, Smartphone anti-spoofing, Klaxon WAV & Volume Lock
├── usb_linux.go                  # Linux cross-platform support
├── inspector_test.go             # Unit tests: 3-Layer Inspector, Anti-2x Dedup & BMP->JPEG
├── dashboard.html                # Embedded Dashboard v3.0 & Splash Screen (//go:embed)
├── versioninfo.json              # Windows PE VERSIONINFO metadata (v3.0.0.0 by SteVenJr Studio)
├── cerberus_icon.png / .ico      # Emblem vektor perisai Cerberus (512px PNG & multi-size ICO)
├── build.sh                      # Skrip cross-compile otomatis ke Cerberus.exe (PE32+ x64)
├── relay/
│   ├── cerberus_wa_relay.py      # HTTP Relay foto + caption ke Baileys dengan cache deduplikasi 30 detik
│   └── cerberus-wa-relay.service # Template systemd service
└── docs/images/                  # Tangkapan layar asli (splash, dashboard-safe, lockdown-alert)
```

---

## Cara Build & Konfigurasi

### 1. Menjalankan Pengujian Otomatis
```bash
go test -v ./...
```

### 2. Cross-Compile ke Windows 64-bit (`Cerberus.exe`)
Gunakan `build.sh` dengan variabel environment opsional untuk menyuntikkan endpoint WhatsApp Relay milik Anda saat build (tanpa menaruh kredensial di dalam source code):

```bash
chmod +x build.sh
WA_RELAY_URL="http://your-server:3998/wa-alert" \
WA_RELAY_KEY="your-secret-key" \
WA_TARGET="628xxxxxxxxxx" \
./build.sh
```

Atau jalankan override saat runtime menggunakan environment variable:
- `CERBERUS_WA_RELAY_URL`
- `CERBERUS_WA_RELAY_KEY`
- `CERBERUS_WA_TARGET`

### 3. Menjalankan WhatsApp Photo Relay (Opsional)
```bash
export CERBERUS_RELAY_KEY="your-secret-key"
export CERBERUS_DEFAULT_TARGET="628xxxxxxxxxx"
export CERBERUS_BOT_URL="http://127.0.0.1:3999/send"
python3 relay/cerberus_wa_relay.py
```

---

## Tim Pengembang & Kredit

Dikembangkan oleh **SteVenJr Studio** untuk **Kelompok 03 — UAS Keamanan Siber**:
- **Steven Erlinto** ([`@stevenjr-yt`](https://github.com/stevenjr-yt)) — Lead Engineer, Architecture & Creator (**SteVenJr Studio**)
- **Nava**
- **Nabila Indah**
- **Gladis Ayunda**
- **Nayla Ulfiatri Marsya**

---

## Hak Cipta (Copyright)

**Copyright &copy; 2026 SteVenJr Studio. All Rights Reserved.**

Seluruh kode sumber, desain antarmuka, emblem ikon Cerberus, serta dokumentasi pada repositori ini merupakan hak cipta milik **SteVenJr Studio**. Dilarang menyalin, memodifikasi, mendistribusikan ulang, atau menggunakan secara komersial tanpa izin tertulis dari pemilik hak cipta. Lihat detail lengkap di berkas [`LICENSE`](LICENSE).

> **Disclaimer Akademik:** Repositori ini dipublikasikan khusus untuk keperluan evaluasi akademik, edukasi pertahanan *endpoint* (*Blue Team*), dan portofolio resmi **SteVenJr Studio**.

<div align="center">
  <sub><strong>Cerberus - USB Sentinel v3.0</strong> &middot; Crafted by <strong>SteVenJr Studio</strong> &middot; &copy; 2026 All Rights Reserved.</sub>
</div>