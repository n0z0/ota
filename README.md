# ota
Onion The Analyst menggunakan AI GROQ

Buat dahulu key anda di:

https://console.groq.com/keys


```sh
export GROQ_API_KEY="gsk_xxxxxxxxxxxxxxxxxxx"
set GROQ_API_KEY="gsk_xxxxxxxxxxxxxxxxxxx"
$env:GROQ_API_KEY="gsk_masukkan_api_key_anda_di_sini"
go run .
```

Hasil dari analisis AI tersebut secara otomatis disimpan di dalam **MongoDB**. 

Lebih tepatnya, program ini tidak membuat file baru, melainkan melakukan *update* (pembaruan) langsung pada dokumen situs onion yang ada di *database* Anda dengan struktur sebagai berikut:

*   **Database:** `osint_tor`
*   **Collection:** `onion_sites`

Setiap kali AI selesai menganalisis satu situs, program menjalankan fungsi `markCompleted()`. Fungsi ini akan mencari situs tersebut berdasarkan ID di *database*, kemudian menambahkan hasil (*output*) AI ke dalam dokumennya. 

Di dalam MongoDB Anda (untuk setiap URL yang selesai dianalisis), dokumen tersebut akan berubah menjadi memiliki *field* baru bernama `ai_analysis`, kira-kira seperti ini wujud aslinya jika Anda melihatnya di database:

```json
{
  "_id": ObjectId("..."),
  "url": "http://contohurl.onion",
  "clean_text": "...",
  "status": "completed",
  "ai_analysis": {
    "kategori": "Hacking Forum",
    "is_leaked_data": true,
    "target_bocor": ["Kementerian X"],
    "jenis_data_bocor": ["KTP", "NIK"],
    "identitas_pelaku": ["@hacker_id"],
    "ringkasan_ancaman": "Terdapat penawaran jual-beli database kependudukan oleh aktor ancaman."
  }
}
```

Jadi, *status* awalnya yang tadinya mungkin cuma `processing_ai` atau `analyzing` diubah menjadi `completed`, dan sebuah *field* `ai_analysis` ditambahkan dengan semua hasil ekstrakannya. 

Nantinya, Anda cukup me-query ke MongoDB (misalnya mencari dokumen dengan `ai_analysis.is_leaked_data: true`) untuk mengumpulkan laporan situs-situs mana saja yang memuat kebocoran data.

## Hasil

Program ini akan memproses data teks dari berbagai situs `.onion` (Dark Web) yang telah dikumpulkan di database, kemudian menggunakan AI (model Groq) untuk mengklasifikasikan konten situs tersebut. Output dari program ini akan diupdate kembali ke koleksi MongoDB dan ditampilkan secara *real-time* di terminal.

Bagi praktisi OSINT (Open-Source Intelligence) dan Cyber Threat Intelligence (CTI), *output* dari tools ini memberikan nilai (**Intelligence Value**) yang sangat bermanfaat, di antaranya:

1. **Klasifikasi Situs Otomatis**: Secara instan mengetahui apakah sebuah situs adalah *Hacking Forum*, *Marketplace*, *Malware/Exploit*, atau sekadar *Blog*, tanpa analis harus mengunjunginya langsung (yang memakan waktu dan berisiko).
2. **Deteksi Dini Kebocoran Data (Data Breach)**: Jika AI mendeteksi adanya sampel data, diskusi, atau penawaran jual-beli data curian, program akan membunyikan peringatan (`⚠️ ALERT DITEMUKAN KEBOCORAN DATA`) di terminal.
3. **Identifikasi Target/Korban**: Mengekstrak secara otomatis entitas yang datanya bocor (misal: nama perusahaan, kementerian, atau negara tertentu).
4. **Kategorisasi Data Sensitif**: Mengidentifikasi jenis data yang terekspos (seperti NIK, KTP, Rekam Medis, *Credit Card*, *Source Code*, atau *Database*).
5. **Profiling Pelaku (Threat Actor)**: Mengumpulkan rekam jejak digital pelaku seperti *username* peretas, ID Telegram/Jabber, email kontak, hingga alamat dompet Kripto (*crypto wallet*) yang dilampirkan di forum.
6. **Ringkasan Ancaman Eksekutif**: Menyediakan satu atau dua kalimat rangkuman ancaman dalam bahasa Indonesia yang bisa langsung dimasukkan ke dalam laporan (*report*) intelijen.

Dengan menggunakan *tools* ini, analis tidak lagi mencari jarum di tumpukan jerami secara manual di dalam jaringan Tor, melainkan mendapatkan lanskap ancaman yang sudah terstruktur dan siap ditindaklanjuti.