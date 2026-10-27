# 🛡️ CyberShield — Sistem Deteksi Cyberbullying

**Analisis dan Deteksi Cyberbullying pada Media Sosial Menggunakan Natural Language Processing dan Social Network Analysis**

---

## 📁 Struktur Proyek

```
program skripsi yuda/
├── cyberbullying_tweets.csv          ← Dataset (47,692 tweet, 6 kategori)
├── cyberbullying_detection.ipynb     ← Notebook Jupyter (JALANKAN INI DULU)
├── requirements.txt                  ← Dependencies Python
├── outputs/                          ← Grafik & CSV hasil notebook (auto-generated)
├── saved_models/
│   ├── mbert_model/                  ← Model mBERT tersimpan (auto-generated)
│   └── mbart_model/                  ← Model mBART tersimpan (auto-generated)
└── website/
    ├── app.py                        ← Flask backend
    ├── templates/
    │   └── index.html                ← Halaman web
    └── static/
        ├── css/style.css             ← Styling
        └── js/main.js                ← Frontend logic
```

---

## 🚀 Cara Menjalankan

### Langkah 1: Install Dependencies

```bash
pip install -r requirements.txt
```

### Langkah 2: Jalankan Notebook Jupyter

```bash
jupyter notebook cyberbullying_detection.ipynb
```

**Jalankan semua cell secara berurutan.** Proses training akan:
- Melatih model mBERT dan mBART (membutuhkan waktu, GPU direkomendasikan)
- Menyimpan model ke `saved_models/`
- Menghasilkan grafik evaluasi di `outputs/`
- Menghasilkan data SNA di `outputs/sna_metrics.csv`

### Langkah 3: Jalankan Website Flask

```bash
cd website
python app.py
```

Buka browser di: **http://127.0.0.1:5000**

---

## 📊 Dataset

- **File:** `cyberbullying_tweets.csv`
- **Jumlah:** 47,692 tweet
- **Kolom:** `tweet_text`, `cyberbullying_type`
- **Kategori:**
  - `age` — Cyberbullying berbasis usia
  - `ethnicity` — Cyberbullying berbasis etnis
  - `gender` — Cyberbullying berbasis gender
  - `not_cyberbullying` — Teks normal/aman
  - `other_cyberbullying` — Cyberbullying jenis lain
  - `religion` — Cyberbullying berbasis agama

---

## 🤖 Model yang Digunakan

| Model | Arsitektur | HuggingFace ID |
|-------|-----------|----------------|
| mBERT | BERT Multilingual | `bert-base-multilingual-cased` |
| mBART | BART Multilingual | `facebook/mbart-large-cc25` |

File bobot model tidak disertakan di repository karena ukurannya sangat besar. Jalankan notebook terlebih dahulu untuk melatih dan menyimpan model secara lokal sebelum menggunakan fitur prediksi website.

---

## 🌐 Fitur Website

1. **Deteksi Teks** — Input teks untuk prediksi real-time
2. **Perbandingan Model** — Chart interaktif mBERT vs mBART
3. **Analisis Jaringan** — Visualisasi SNA dan top aktor
4. **Analisis CSV** — Upload CSV untuk analisis massal

---

## ❓ Troubleshooting

| Masalah | Solusi |
|---------|--------|
| "Model tidak tersedia" | Jalankan notebook terlebih dahulu |
| Training sangat lambat | Gunakan GPU (CUDA) atau kurangi `MBERT_EPOCHS` di notebook |
| Import error | Jalankan `pip install -r requirements.txt` |
| Port 5000 sudah digunakan | Ubah `port=5001` di `app.py` |
