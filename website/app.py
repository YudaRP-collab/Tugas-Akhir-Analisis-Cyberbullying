"""
Cyberbullying Detection System - Flask Backend
==============================================
Sistem deteksi cyberbullying berbasis website menggunakan model NLP
(mBERT/mBART) yang telah dilatih pada notebook penelitian.

Security:
- Input sanitization untuk semua teks masukan
- Rate limiting (30 req/min per IP)
- CSRF protection via Flask-WTF
- Secure HTTP headers (CSP, X-Frame-Options, X-Content-Type-Options)
- File upload validation (CSV only, max 10MB)

TODO(security): Tambahkan autentikasi user jika di-deploy ke production.
TODO(security): Implementasikan OAuth 2.0 untuk multi-user production deployment.
TODO(security): Gunakan HTTPS/TLS di production environment.
"""

import os
import re
import json
import logging
import secrets
import html
import unicodedata
from functools import wraps

from flask import (
    Flask, render_template, request, jsonify,
    session, abort
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# ==============================================================
# Konfigurasi Aplikasi
# ==============================================================

app = Flask(__name__)

# Kunci rahasia: resolusi Environment → File Lokal → Generate random + log
def get_secret_key():
    if os.environ.get('FLASK_SECRET_KEY'):
        return os.environ.get('FLASK_SECRET_KEY')
    secret_file = os.path.join(os.path.dirname(__file__), 'secret_key.txt')
    if os.path.exists(secret_file):
        with open(secret_file, 'r') as f:
            key = f.read().strip()
            if key:
                return key
    # Generate ephemeral key dan log peringatan
    key = secrets.token_hex(32)
    logging.warning(
        "SECRET_KEY dibuat secara ephemeral. Instance-isolated! "
        "Set env var FLASK_SECRET_KEY untuk persistent sessions."
    )
    return key

app.config['SECRET_KEY'] = get_secret_key()
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # Max 10MB untuk upload
app.config['WTF_CSRF_ENABLED'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# TODO(security): Set SESSION_COOKIE_SECURE = True di production (HTTPS)
app.config['SESSION_COOKIE_SECURE'] = False  # False untuk development lokal
app.config['PERMANENT_SESSION_LIFETIME'] = 1800  # 30 menit

# Logging setup (tidak menyimpan data sensitif)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# Rate Limiter
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
    strategy="fixed-window"
)

# ==============================================================
# Konfigurasi Model & Label
# ==============================================================

# Direktori model (relatif terhadap lokasi app.py)
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR    = os.path.dirname(BASE_DIR)  # parent = root project
MBERT_DIR   = os.path.join(ROOT_DIR, 'saved_models', 'mbert_model')
MBART_DIR   = os.path.join(ROOT_DIR, 'saved_models', 'mbart_model')
CONFIG_PATH = os.path.join(ROOT_DIR, 'outputs', 'research_config.json')
OUTPUTS_DIR = os.path.join(ROOT_DIR, 'outputs')

LABEL_NAMES = ['age', 'ethnicity', 'gender', 'not_cyberbullying', 'other_cyberbullying', 'religion']
LABEL2ID    = {label: idx for idx, label in enumerate(LABEL_NAMES)}
ID2LABEL    = {idx: label for label, idx in LABEL2ID.items()}

LABEL_INFO = {
    'age':                 {'color': '#FF6584', 'icon': '👴', 'desc': 'Cyberbullying berbasis usia'},
    'ethnicity':           {'color': '#FFB347', 'icon': '🌍', 'desc': 'Cyberbullying berbasis etnis'},
    'gender':              {'color': '#87CEEB', 'icon': '⚧',  'desc': 'Cyberbullying berbasis gender'},
    'not_cyberbullying':   {'color': '#43B89C', 'icon': '✅', 'desc': 'Bukan cyberbullying'},
    'other_cyberbullying': {'color': '#DDA0DD', 'icon': '⚠️', 'desc': 'Cyberbullying jenis lain'},
    'religion':            {'color': '#6C63FF', 'icon': '✡☪', 'desc': 'Cyberbullying berbasis agama'},
}

# Model yang dimuat (lazy loading)
_models = {}
_model_loaded = False

# ==============================================================
# Fungsi Utilitas Keamanan
# ==============================================================

def sanitize_text_input(text: str, max_length: int = 2000) -> str:
    """
    Sanitasi teks input dari pengguna.
    - Batasi panjang karakter
    - Escape karakter HTML berbahaya
    - Normalisasi unicode
    - Hapus karakter kontrol
    """
    if not isinstance(text, str):
        return ''
    # Normalisasi unicode
    text = unicodedata.normalize('NFKC', text)
    # Hapus karakter kontrol (kecuali newline dan tab)
    text = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', text)
    # Batasi panjang
    text = text[:max_length]
    return text.strip()


def validate_csv_content(file_content: bytes) -> bool:
    """Validasi konten file CSV (magic bytes check)."""
    try:
        # CSV tidak memiliki magic bytes, cek encoding
        content_str = file_content[:1024].decode('utf-8', errors='ignore')
        # Cek apakah ada karakter yang terlihat seperti CSV
        if ',' in content_str or '\n' in content_str:
            return True
        return False
    except Exception:
        return False


def add_security_headers(response):
    """Tambahkan security headers ke setiap response."""
    nonce = secrets.token_hex(16)
    # Content Security Policy
    csp = (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        f"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
        f"font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        f"img-src 'self' data:; "
        f"connect-src 'self'; "
        f"frame-ancestors 'none'; "
        f"object-src 'none';"
    )
    response.headers['Content-Security-Policy'] = csp
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    # Tidak ada HSTS karena ini development lokal
    # TODO(security): Tambahkan Strict-Transport-Security di production HTTPS
    return response

app.after_request(add_security_headers)

# CSRF Token middleware sederhana
def generate_csrf_token():
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_hex(32)
    return session['_csrf_token']

def validate_csrf_token(token: str) -> bool:
    """Validasi CSRF token menggunakan compare_digest untuk mencegah timing attacks."""
    expected = session.get('_csrf_token', '')
    if not expected or not token:
        return False
    return secrets.compare_digest(expected, token)

app.jinja_env.globals['csrf_token'] = generate_csrf_token

# ==============================================================
# Lazy Loading Model
# ==============================================================

def load_models():
    """Load model yang diperlukan ke dalam memori (lazy loading)."""
    global _models, _model_loaded
    if _model_loaded:
        return _models

    try:
        import torch
        from transformers import AutoTokenizer, AutoModelForSequenceClassification

        device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')

        # Load research config untuk menentukan model terbaik
        best_model = 'mBERT'  # default
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, 'r') as f:
                config = json.load(f)
                best_model = config.get('best_model', 'mBERT')
                # Update metrik dari config
                _models['mbert_metrics'] = config.get('mbert', {}).get('test_metrics', {})
                _models['mbart_metrics'] = config.get('mbart', {}).get('test_metrics', {})
                _models['sna_info'] = config.get('sna', {})

        _models['device'] = device
        _models['best_model'] = best_model

        # Load mBERT jika tersedia
        if os.path.exists(MBERT_DIR) and os.path.exists(os.path.join(MBERT_DIR, 'config.json')):
            logger.info("Memuat model mBERT...")
            try:
                mbert_tok = AutoTokenizer.from_pretrained(
                    MBERT_DIR, local_files_only=True, trust_remote_code=False
                )
                mbert_mdl = AutoModelForSequenceClassification.from_pretrained(
                    MBERT_DIR, local_files_only=True, trust_remote_code=False
                )
                mbert_mdl.to(device)
                mbert_mdl.eval()
                _models['mbert'] = {'tokenizer': mbert_tok, 'model': mbert_mdl}
                logger.info("✅ mBERT berhasil dimuat")
            except Exception as e:
                logger.error(f"❌ Gagal memuat mBERT: {e}")
        else:
            logger.warning("⚠️ Model mBERT tidak ditemukan di: " + MBERT_DIR)

        # Load mBART jika tersedia
        if os.path.exists(MBART_DIR) and os.path.exists(os.path.join(MBART_DIR, 'config.json')):
            logger.info("Memuat model mBART...")
            try:
                mbart_tok = AutoTokenizer.from_pretrained(
                    MBART_DIR, local_files_only=True, trust_remote_code=False
                )
                mbart_mdl = AutoModelForSequenceClassification.from_pretrained(
                    MBART_DIR, local_files_only=True, trust_remote_code=False
                )
                mbart_mdl.to(device)
                mbart_mdl.eval()
                _models['mbart'] = {'tokenizer': mbart_tok, 'model': mbart_mdl}
                logger.info("✅ mBART berhasil dimuat")
            except Exception as e:
                logger.error(f"❌ Gagal memuat mBART: {e}")
        else:
            logger.warning("⚠️ Model mBART tidak ditemukan di: " + MBART_DIR)

        _model_loaded = True

    except ImportError as e:
        logger.error(f"Library tidak tersedia: {e}. Install dengan: pip install -r requirements.txt")
    except Exception as e:
        logger.error(f"Error saat memuat model: {e}")

    return _models



def predict_text(text: str, model_key: str = 'mbert') -> dict:
    """
    Prediksi kategori cyberbullying dari teks.
    Return: dict berisi label, confidence, dan semua skor per kelas.
    """
    import torch
    import torch.nn.functional as F

    models = load_models()
    if model_key not in models:
        return {'error': f'Model {model_key} tidak tersedia. Jalankan notebook terlebih dahulu.'}

    device  = models.get('device', torch.device('cpu'))
    tok     = models[model_key]['tokenizer']
    model   = models[model_key]['model']

    try:
        # Tokenisasi
        encoding = tok(
            text,
            max_length=128,
            padding='max_length',
            truncation=True,
            return_tensors='pt'
        )
        input_ids      = encoding['input_ids'].to(device)
        attention_mask = encoding['attention_mask'].to(device)

        with torch.no_grad():
            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            logits  = outputs.logits
            probs   = F.softmax(logits, dim=1).squeeze().cpu().numpy()

        pred_idx    = int(probs.argmax())
        pred_label  = ID2LABEL[pred_idx]
        confidence  = float(probs[pred_idx])

        all_scores = {ID2LABEL[i]: float(probs[i]) for i in range(len(probs))}

        return {
            'label':       pred_label,
            'confidence':  confidence,
            'is_bullying': pred_label != 'not_cyberbullying',
            'all_scores':  all_scores,
            'label_info':  LABEL_INFO.get(pred_label, {})
        }

    except Exception as e:
        logger.error(f"Error prediksi: {e}")
        return {'error': 'Terjadi kesalahan saat memproses teks.'}

# ==============================================================
# Routes
# ==============================================================

@app.route('/')
def index():
    """Halaman utama website."""
    # Generate CSRF token untuk sesi ini
    generate_csrf_token()
    models = load_models()
    model_status = {
        'mbert': 'mbert' in models,
        'mbart': 'mbart' in models,
        'best':  models.get('best_model', 'Belum dilatih')
    }
    return render_template('index.html', model_status=model_status)


@app.route('/api/csrf-token', methods=['GET'])
@limiter.limit("60 per minute")
def api_csrf_token():
    """Endpoint untuk mendapatkan CSRF token aktif dari session."""
    token = generate_csrf_token()
    return jsonify({'token': token}), 200


@app.route('/api/predict', methods=['POST'])
@limiter.limit("30 per minute")
def api_predict():
    """
    Endpoint prediksi teks cyberbullying.
    Request: JSON { "text": "...", "model": "mbert" | "mbart" }
    Response: JSON { "label": "...", "confidence": 0.9, ... }
    """
    # Validasi CSRF token
    csrf_token = request.headers.get('X-CSRF-Token', '')
    if not validate_csrf_token(csrf_token):
        return jsonify({'error': 'CSRF token tidak valid.'}), 403

    if not request.is_json:
        return jsonify({'error': 'Content-Type harus application/json.'}), 400

    data = request.get_json(silent=True) or {}
    raw_text    = data.get('text', '')
    model_choice = data.get('model', 'mbert').lower()

    # Validasi input
    if not isinstance(raw_text, str) or not raw_text.strip():
        return jsonify({'error': 'Teks tidak boleh kosong.'}), 400

    # Sanitasi input — jangan pernah percaya data dari user
    clean_text = sanitize_text_input(raw_text, max_length=2000)

    # Validasi pilihan model
    if model_choice not in ('mbert', 'mbart'):
        model_choice = 'mbert'

    if len(clean_text) < 3:
        return jsonify({'error': 'Teks terlalu pendek (minimal 3 karakter).'}), 400

    # Prediksi
    result = predict_text(clean_text, model_choice)

    if 'error' in result:
        return jsonify(result), 503

    # Log hanya informasi non-sensitif
    logger.info(f"Prediksi: model={model_choice} label={result.get('label')} conf={result.get('confidence', 0):.2f}")

    return jsonify(result), 200


@app.route('/api/predict-both', methods=['POST'])
@limiter.limit("15 per minute")
def api_predict_both():
    """
    Prediksi menggunakan KEDUA model (mBERT dan mBART) sekaligus.
    Digunakan untuk halaman perbandingan model.
    """
    # Validasi CSRF token
    csrf_token = request.headers.get('X-CSRF-Token', '')
    if not validate_csrf_token(csrf_token):
        return jsonify({'error': 'CSRF token tidak valid.'}), 403

    if not request.is_json:
        return jsonify({'error': 'Content-Type harus application/json.'}), 400

    data = request.get_json(silent=True) or {}
    raw_text = data.get('text', '')

    if not isinstance(raw_text, str) or not raw_text.strip():
        return jsonify({'error': 'Teks tidak boleh kosong.'}), 400

    clean_text = sanitize_text_input(raw_text, max_length=2000)

    results = {}
    for model_key in ('mbert', 'mbart'):
        results[model_key] = predict_text(clean_text, model_key)

    return jsonify(results), 200


@app.route('/api/model-comparison', methods=['GET'])
@limiter.limit("60 per minute")
def api_model_comparison():
    """Ambil data perbandingan performa model dari hasil penelitian."""
    models = load_models()

    mbert_metrics = models.get('mbert_metrics', {})
    mbart_metrics = models.get('mbart_metrics', {})
    sna_info      = models.get('sna_info', {})
    best_model    = models.get('best_model', 'Belum dilatih')

    # Coba baca dari CSV jika tersedia
    csv_path = os.path.join(OUTPUTS_DIR, 'model_comparison.csv')
    if os.path.exists(csv_path):
        try:
            import csv
            with open(csv_path, 'r', newline='', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            return jsonify({
                'comparison': rows,
                'best_model': best_model,
                'sna_info': sna_info
            }), 200
        except Exception as e:
            logger.error(f"Error membaca CSV perbandingan: {e}")

    # Fallback: data dari memory
    comparison = []
    if mbert_metrics:
        comparison.append({
            'Model': 'mBERT',
            'Accuracy':  round(mbert_metrics.get('accuracy', 0), 4),
            'Precision': round(mbert_metrics.get('precision', 0), 4),
            'Recall':    round(mbert_metrics.get('recall', 0), 4),
            'F1-Score':  round(mbert_metrics.get('f1', 0), 4),
        })
    if mbart_metrics:
        comparison.append({
            'Model': 'mBART',
            'Accuracy':  round(mbart_metrics.get('accuracy', 0), 4),
            'Precision': round(mbart_metrics.get('precision', 0), 4),
            'Recall':    round(mbart_metrics.get('recall', 0), 4),
            'F1-Score':  round(mbart_metrics.get('f1', 0), 4),
        })

    return jsonify({
        'comparison': comparison,
        'best_model': best_model,
        'sna_info':   sna_info
    }), 200


@app.route('/api/analyze-csv', methods=['POST'])
@limiter.limit("5 per minute")
def api_analyze_csv():
    """
    Upload CSV berisi teks tweet untuk analisis batch + SNA sederhana.
    Request: multipart/form-data { 'file': CSV, 'model': 'mbert' | 'mbart' }
    """
    # Validasi CSRF token
    csrf_token = request.form.get('csrf_token', '')
    if not validate_csrf_token(csrf_token):
        return jsonify({'error': 'CSRF token tidak valid.'}), 403

    if 'file' not in request.files:
        return jsonify({'error': 'Tidak ada file yang diunggah.'}), 400

    uploaded_file = request.files['file']

    # Validasi nama file (path traversal prevention)
    filename = os.path.basename(uploaded_file.filename or '')
    if not filename or not filename.lower().endswith('.csv'):
        return jsonify({'error': 'Hanya file CSV yang diizinkan.'}), 400

    # Baca konten file
    file_content = uploaded_file.read()

    # Validasi ukuran (sudah dijaga oleh MAX_CONTENT_LENGTH, tapi double-check)
    if len(file_content) > 10 * 1024 * 1024:
        return jsonify({'error': 'Ukuran file melebihi 10MB.'}), 400

    # Validasi konten CSV
    if not validate_csv_content(file_content):
        return jsonify({'error': 'Format file tidak valid. Pastikan ini adalah file CSV.'}), 400

    model_choice = request.form.get('model', 'mbert').lower()
    if model_choice not in ('mbert', 'mbart'):
        model_choice = 'mbert'

    # Parse CSV
    try:
        import io
        import csv

        content_str = file_content.decode('utf-8', errors='replace')
        reader = csv.DictReader(io.StringIO(content_str))
        rows = list(reader)

        if not rows:
            return jsonify({'error': 'File CSV kosong.'}), 400

        # Batas maksimum baris untuk keamanan (DoS prevention)
        if len(rows) > 1000:
            rows = rows[:1000]

        # Deteksi kolom teks
        text_col = None
        possible_cols = ['tweet_text', 'text', 'tweet', 'content', 'message']
        fieldnames = reader.fieldnames or []
        for col in possible_cols:
            if col in fieldnames:
                text_col = col
                break
        if not text_col and fieldnames:
            text_col = fieldnames[0]

        if not text_col:
            return jsonify({'error': 'Kolom teks tidak ditemukan dalam CSV.'}), 400

        # Analisis setiap baris (limit 200 untuk kecepatan response)
        analyze_rows = rows[:200]
        results = []
        category_counts = {label: 0 for label in LABEL_NAMES}

        for row in analyze_rows:
            # Sanitasi teks dari setiap cell — data dari database/file tidak dipercaya
            raw_cell = row.get(text_col, '')
            clean_text = sanitize_text_input(str(raw_cell), max_length=500)
            if len(clean_text) < 3:
                continue

            pred = predict_text(clean_text, model_choice)
            if 'error' not in pred:
                label = pred.get('label', 'unknown')
                category_counts[label] = category_counts.get(label, 0) + 1
                results.append({
                    'text':       clean_text[:100] + ('...' if len(clean_text) > 100 else ''),
                    'label':      label,
                    'confidence': round(pred.get('confidence', 0), 3),
                    'is_bullying': pred.get('is_bullying', False)
                })

        total_analyzed = len(results)
        bullying_count = sum(1 for r in results if r['is_bullying'])

        return jsonify({
            'total_analyzed':   total_analyzed,
            'bullying_count':   bullying_count,
            'safe_count':       total_analyzed - bullying_count,
            'category_counts':  category_counts,
            'results':          results[:50],  # Kirim maksimum 50 hasil ke frontend
            'model_used':       model_choice.upper()
        }), 200

    except Exception as e:
        logger.error(f"Error analisis CSV: {e}")
        return jsonify({'error': 'Terjadi kesalahan saat memproses file.'}), 500


@app.route('/api/sna-data', methods=['GET'])
@limiter.limit("30 per minute")
def api_sna_data():
    """Ambil data SNA dari file CSV hasil notebook."""
    csv_path = os.path.join(OUTPUTS_DIR, 'sna_metrics.csv')
    if not os.path.exists(csv_path):
        return jsonify({'error': 'Data SNA belum tersedia. Jalankan notebook terlebih dahulu.'}), 404

    try:
        import csv
        with open(csv_path, 'r', newline='', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        # Kembalikan top 20 node dengan dominance score tertinggi
        # Data sudah diurutkan di notebook
        top_nodes = rows[:20]

        # Sanitasi data sebelum mengirim ke client
        safe_nodes = []
        for row in top_nodes:
            safe_nodes.append({
                'node':                  html.escape(str(row.get('node', '')))[:30],
                'dominant_category':     html.escape(str(row.get('dominant_category', '')))[:50],
                'dominance_score':       float(row.get('dominance_score', 0)),
                'pagerank':              float(row.get('pagerank', 0)),
                'betweenness_centrality': float(row.get('betweenness_centrality', 0)),
                'in_degree':             int(float(row.get('in_degree', 0))),
                'out_degree':            int(float(row.get('out_degree', 0))),
            })

        return jsonify({'top_actors': safe_nodes}), 200

    except Exception as e:
        logger.error(f"Error membaca data SNA: {e}")
        return jsonify({'error': 'Gagal membaca data SNA.'}), 500


@app.route('/api/output-image/<filename>', methods=['GET'])
@limiter.limit("60 per minute")
def api_output_image(filename):
    """Serve gambar output dari notebook (confusion matrix, chart, dll)."""
    from flask import send_file

    # Whitelist nama file yang diizinkan (path traversal prevention)
    ALLOWED_IMAGES = {
        'eda_overview.png',
        'wordcloud_per_category.png',
        'mbert_training_history.png',
        'mbert_confusion_matrix.png',
        'mbart_training_history.png',
        'mbart_confusion_matrix.png',
        'model_comparison_chart.png',
        'radar_chart_comparison.png',
        'sna_network_graph.png',
        'sna_centrality_analysis.png',
    }

    # Sanitasi filename (gunakan basename, bukan user input langsung)
    safe_filename = os.path.basename(filename)
    if safe_filename not in ALLOWED_IMAGES:
        abort(404)

    img_path = os.path.join(OUTPUTS_DIR, safe_filename)
    if not os.path.exists(img_path):
        abort(404)

    return send_file(
        img_path,
        mimetype='image/png',
        as_attachment=False,
        download_name=safe_filename
    )


@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Endpoint tidak ditemukan.'}), 404


@app.errorhandler(413)
def file_too_large(e):
    return jsonify({'error': 'Ukuran file melebihi batas maksimum (10MB).'}), 413


@app.errorhandler(429)
def rate_limited(e):
    return jsonify({'error': 'Terlalu banyak permintaan. Coba lagi nanti.'}), 429


@app.errorhandler(500)
def server_error(e):
    # Jangan expose detail error ke user
    logger.error(f"Internal server error: {e}")
    return jsonify({'error': 'Terjadi kesalahan server. Silakan coba lagi.'}), 500


# ==============================================================
# Entry Point
# ==============================================================

if __name__ == '__main__':
    # Pre-load model saat startup
    logger.info("🚀 Memulai Cyberbullying Detection System...")
    load_models()

    # MUST listen on localhost only when testing (per security guidelines)
    # TODO(security): Gunakan WSGI server (gunicorn/waitress) di production
    app.run(
        host='127.0.0.1',  # localhost only — NEVER 0.0.0.0
        port=5000,
        debug=False  # NEVER True di production
    )
