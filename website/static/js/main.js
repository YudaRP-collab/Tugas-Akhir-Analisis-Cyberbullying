/**
 * CyberShield — Frontend JavaScript
 * Analisis dan Deteksi Cyberbullying dengan NLP & SNA
 *
 * Security:
 * - Semua DOM manipulation menggunakan textContent / createElement (bukan innerHTML)
 * - CSRF token disertakan di setiap request API yang mengubah state
 * - Input sudah disanitasi di backend, tapi textarea dibatasi maxlength di frontend
 * - Tidak ada data sensitif di localStorage / sessionStorage
 * - console.log tidak mencetak data user
 */

'use strict';

/* ================================================================
   1. CONSTANTS & CONFIG
================================================================ */
const LABEL_META = {
    age:                 { color: '#D94867', bg: 'rgba(217,72,103,0.12)', icon: '👴', text: 'Age Bullying' },
    ethnicity:           { color: '#A86500', bg: 'rgba(168,101,0,0.12)', icon: '🌍', text: 'Ethnicity Bullying' },
    gender:              { color: '#27799A', bg: 'rgba(39,121,154,0.12)', icon: '⚧',  text: 'Gender Bullying' },
    not_cyberbullying:   { color: '#25876E', bg: 'rgba(37,135,110,0.12)', icon: '✅', text: 'Tidak Berbahaya' },
    other_cyberbullying: { color: '#86519C', bg: 'rgba(134,81,156,0.12)', icon: '⚠️', text: 'Cyberbullying Lainnya' },
    religion:            { color: '#5B52D5', bg: 'rgba(91,82,213,0.12)', icon: '✡',  text: 'Religion Bullying' },
};

/* ================================================================
   2. UTILITIES
================================================================ */

/**
 * Ambil CSRF token dari meta tag yang di-render oleh Flask server.
 * Token sudah tersedia sejak halaman dimuat - tidak perlu API call tambahan.
 */
let _cachedCsrfToken = null;
function getCsrfToken() {
    if (_cachedCsrfToken) return _cachedCsrfToken;
    // Baca dari meta tag (di-inject oleh Flask saat render halaman)
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.getAttribute('content')) {
        _cachedCsrfToken = meta.getAttribute('content');
        return _cachedCsrfToken;
    }
    // Fallback: baca dari hidden input batch form jika ada
    const hiddenInput = document.getElementById('batch-csrf');
    if (hiddenInput && hiddenInput.value) {
        _cachedCsrfToken = hiddenInput.value;
        return _cachedCsrfToken;
    }
    return '';
}

/** Fetch CSRF token dari server (fallback jika meta tag tidak tersedia) */
async function fetchCsrfToken() {
    const fromMeta = getCsrfToken();
    if (fromMeta) return fromMeta;
    try {
        const resp = await fetch('/api/csrf-token', {
            method: 'GET',
            credentials: 'same-origin'
        });
        if (resp.ok) {
            const data = await resp.json();
            _cachedCsrfToken = data.token || '';
            return _cachedCsrfToken;
        }
    } catch (_) {
        // Tidak log error yang berisi info sensitif
    }
    return '';
}

/** Ambil token dari cookie (untuk CSRF non-httpOnly) */
function getCookieValue(name) {
    const match = document.cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
    return match ? decodeURIComponent(match[1]) : '';
}

/** Buat element dengan textContent (aman dari XSS) */
function createEl(tag, options = {}) {
    const el = document.createElement(tag);
    if (options.className) el.className = options.className;
    if (options.text !== undefined) el.textContent = options.text;
    if (options.id) el.id = options.id;
    if (options.role) el.setAttribute('role', options.role);
    if (options.ariaLabel) el.setAttribute('aria-label', options.ariaLabel);
    return el;
}

/** Format angka sebagai persentase */
function toPercent(val, decimals = 2) {
    return (val * 100).toFixed(decimals) + '%';
}

/** Toast notification system (tidak menggunakan native alert) */
let toastContainer = null;
function showToast(message, type = 'info', duration = 4000) {
    if (!toastContainer) {
        toastContainer = document.createElement('div');
        toastContainer.className = 'toast-container';
        toastContainer.setAttribute('role', 'alert');
        toastContainer.setAttribute('aria-live', 'assertive');
        document.body.appendChild(toastContainer);
    }

    const toast = createEl('div', { className: `toast ${type}` });
    toast.textContent = message; // Aman: textContent, bukan innerHTML

    toastContainer.appendChild(toast);

    setTimeout(() => {
        toast.classList.add('removing');
        setTimeout(() => {
            if (toast.parentNode) toast.parentNode.removeChild(toast);
        }, 300);
    }, duration);
}

/** Scroll ke section tertentu dengan smooth */
function scrollToMain() {
    const el = document.getElementById('main-content');
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

/** Format bytes ke ukuran yang dapat dibaca manusia */
function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/* ================================================================
   3. NAVIGATION & TABS
================================================================ */
function initNavigation() {
    const navBtns = document.querySelectorAll('.nav-btn[data-tab]');
    const tabPanels = document.querySelectorAll('.tab-panel');

    function switchTab(targetTab) {
        navBtns.forEach(btn => {
            const isActive = btn.dataset.tab === targetTab;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
        });

        tabPanels.forEach(panel => {
            const isTarget = panel.id === `tab-${targetTab}`;
            panel.classList.toggle('active', isTarget);
            if (isTarget) {
                panel.removeAttribute('hidden');
            } else {
                panel.setAttribute('hidden', '');
            }
        });

        // Trigger tab-specific initialization
        if (targetTab === 'compare') initCompareTab();
        if (targetTab === 'sna')     initSnaTab();
        if (targetTab === 'batch')   initBatchCsrfToken();

        scrollToMain();
    }

    navBtns.forEach(btn => {
        btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Hero CTAs
    const heroCta = document.getElementById('hero-cta-detect');
    const heroCompare = document.getElementById('hero-cta-compare');
    if (heroCta) heroCta.addEventListener('click', () => switchTab('detect'));
    if (heroCompare) heroCompare.addEventListener('click', () => switchTab('compare'));

    // Navbar scroll effect
    window.addEventListener('scroll', () => {
        const navbar = document.getElementById('navbar');
        if (navbar) navbar.classList.toggle('scrolled', window.scrollY > 20);
    }, { passive: true });
}

/* ================================================================
   4. DETECT TAB — Text Prediction
================================================================ */
function initDetectTab() {
    const textarea       = document.getElementById('detect-textarea');
    const charCount      = document.getElementById('char-count');
    const btnDetect      = document.getElementById('btn-detect');
    const btnClear       = document.getElementById('btn-clear-text');
    const btnDetectText  = document.getElementById('btn-detect-text');
    const detectSpinner  = document.getElementById('detect-spinner');
    const resultContent  = document.getElementById('result-content');
    const resultPlaceholder = document.getElementById('result-placeholder');
    const resultBoth     = document.getElementById('result-both');
    const exampleChips   = document.querySelectorAll('.example-chip');
    const modelOptions   = document.querySelectorAll('input[name="model-choice"]');

    // Char count update
    textarea.addEventListener('input', () => {
        const len = textarea.value.length;
        const max = parseInt(textarea.getAttribute('maxlength') || 2000);
        if (charCount) {
            charCount.textContent = `${len} / ${max}`;
            charCount.classList.toggle('warning', len > max * 0.8);
            charCount.classList.toggle('danger', len > max * 0.95);
        }
    });

    // Clear button
    if (btnClear) {
        btnClear.addEventListener('click', () => {
            textarea.value = '';
            textarea.dispatchEvent(new Event('input'));
            textarea.focus();
        });
    }

    // Example chips — data-text diset via attribute, tidak di-eval
    exampleChips.forEach(chip => {
        chip.addEventListener('click', () => {
            // Baca dari attribute data-text (aman karena bukan innerHTML)
            const exampleText = chip.getAttribute('data-text') || '';
            textarea.value = exampleText;
            textarea.dispatchEvent(new Event('input'));
            textarea.focus();
        });
    });

    // Model option visual sync
    modelOptions.forEach(radio => {
        radio.addEventListener('change', () => {
            document.querySelectorAll('.model-option').forEach(opt => opt.classList.remove('active'));
            const parentLabel = radio.closest('.model-option');
            if (parentLabel) parentLabel.classList.add('active');
        });
    });

    // Detect button
    if (btnDetect) {
        btnDetect.addEventListener('click', async () => {
            const text = textarea.value.trim();
            if (!text) {
                showToast('Masukkan teks terlebih dahulu.', 'error');
                textarea.focus();
                return;
            }

            const selectedModel = document.querySelector('input[name="model-choice"]:checked');
            const modelChoice = selectedModel ? selectedModel.value : 'mbert';

            // Show loading state
            btnDetect.disabled = true;
            if (btnDetectText) btnDetectText.textContent = 'Menganalisis...';
            if (detectSpinner) detectSpinner.style.display = 'inline-flex';

            // Hide previous result
            if (resultContent) resultContent.style.display = 'none';
            if (resultBoth) resultBoth.style.display = 'none';
            if (resultPlaceholder) resultPlaceholder.style.display = 'none';

            try {
                if (modelChoice === 'both') {
                    await predictBothModels(text);
                } else {
                    await predictSingleModel(text, modelChoice);
                }
            } catch (err) {
                // Log hanya informasi non-sensitif
                console.error('Prediction request failed');
                showToast('Gagal terhubung ke server. Pastikan Flask berjalan.', 'error');
                if (resultPlaceholder) resultPlaceholder.style.display = 'flex';
            } finally {
                btnDetect.disabled = false;
                if (btnDetectText) btnDetectText.textContent = 'Analisis Teks';
                if (detectSpinner) detectSpinner.style.display = 'none';
            }
        });
    }
}

/** Prediksi menggunakan satu model */
async function predictSingleModel(text, modelKey) {
    const csrfToken = getCsrfToken() || await fetchCsrfToken();

    const resp = await fetch('/api/predict', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken
        },
        credentials: 'same-origin',
        body: JSON.stringify({ text, model: modelKey })
    });

    if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        // Tampilkan pesan error yang aman (tidak expose detail server)
        showToast(errData.error || 'Terjadi kesalahan server.', 'error');
        document.getElementById('result-placeholder').style.display = 'flex';
        return;
    }

    const data = await resp.json();
    renderSingleResult(data, modelKey);
}

/** Prediksi menggunakan kedua model sekaligus */
async function predictBothModels(text) {
    const csrfToken = getCsrfToken() || await fetchCsrfToken();

    const resp = await fetch('/api/predict-both', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken
        },
        credentials: 'same-origin',
        body: JSON.stringify({ text })
    });

    if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        showToast(errData.error || 'Terjadi kesalahan server.', 'error');
        document.getElementById('result-placeholder').style.display = 'flex';
        return;
    }

    const data = await resp.json();
    renderBothResults(data);
}

/** Render hasil prediksi satu model */
function renderSingleResult(data, modelKey) {
    const resultContent    = document.getElementById('result-content');
    const resultPlaceholder = document.getElementById('result-placeholder');
    const resultBoth       = document.getElementById('result-both');

    if (data.error) {
        showToast(data.error, 'error');
        resultPlaceholder.style.display = 'flex';
        return;
    }

    const label    = data.label || 'unknown';
    const meta     = LABEL_META[label] || { color: '#888', bg: 'rgba(128,128,128,0.1)', icon: '❓', text: label };
    const confidence = data.confidence || 0;
    const allScores  = data.all_scores || {};
    const isBully    = data.is_bullying || false;

    // Set verdict icon & label
    const verdictIcon = document.getElementById('result-verdict-icon');
    const verdictLabel = document.getElementById('result-verdict-label');
    const verdictDesc  = document.getElementById('result-verdict-desc');
    const mainContainer = document.getElementById('result-main-container');

    if (verdictIcon) verdictIcon.textContent = meta.icon;
    if (verdictLabel) {
        verdictLabel.textContent = meta.text;
        verdictLabel.style.color = meta.color;
    }
    if (verdictDesc) {
        verdictDesc.textContent = isBully
            ? `⚠️ Konten ini terdeteksi sebagai cyberbullying oleh ${modelKey.toUpperCase()}`
            : `✅ Konten ini dinyatakan aman oleh ${modelKey.toUpperCase()}`;
    }
    if (mainContainer) {
        mainContainer.style.background = meta.bg;
        mainContainer.style.borderColor = meta.color + '40';
    }

    // Confidence bar
    const confBar   = document.getElementById('confidence-bar-fill');
    const confVal   = document.getElementById('confidence-value');
    const confAria  = document.getElementById('confidence-bar-aria');
    if (confBar)  confBar.style.width   = toPercent(confidence, 1);
    if (confVal)  confVal.textContent   = toPercent(confidence, 2);
    if (confAria) confAria.setAttribute('aria-valuenow', Math.round(confidence * 100));

    // All scores grid — menggunakan createElement, bukan innerHTML
    const scoresGrid = document.getElementById('all-scores-grid');
    if (scoresGrid) {
        scoresGrid.replaceChildren(); // Bersihkan isi (aman, tanpa innerHTML)

        // Urutkan dari skor tertinggi ke terendah
        const sortedScores = Object.entries(allScores).sort((a, b) => b[1] - a[1]);
        sortedScores.forEach(([scoreLabel, scoreVal]) => {
            const m = LABEL_META[scoreLabel] || { color: '#888', text: scoreLabel };

            const row = createEl('div', { className: 'score-row' });

            const labelEl = createEl('span', { className: 'score-label', text: m.text || scoreLabel });

            const barWrap = createEl('div', { className: 'score-bar-wrap' });
            const barFill = createEl('div', { className: 'score-bar' });
            barFill.style.width = toPercent(scoreVal, 1);
            barFill.style.background = m.color || '#5B52D5';
            barWrap.appendChild(barFill);

            const pct = createEl('span', { className: 'score-pct', text: toPercent(scoreVal, 1) });

            row.appendChild(labelEl);
            row.appendChild(barWrap);
            row.appendChild(pct);
            scoresGrid.appendChild(row);
        });
    }

    // Show result
    if (resultContent) resultContent.style.display = 'block';
    if (resultPlaceholder) resultPlaceholder.style.display = 'none';
    if (resultBoth) resultBoth.style.display = 'none';
}

/** Render perbandingan kedua model */
function renderBothResults(data) {
    const resultContent    = document.getElementById('result-content');
    const resultPlaceholder = document.getElementById('result-placeholder');
    const resultBoth       = document.getElementById('result-both');

    const mbert = data.mbert || {};
    const mbart = data.mbart || {};

    function fillBothCard(prefix, modelData) {
        const meta = LABEL_META[modelData.label] || { color: '#888', text: modelData.label || '—' };
        const verdEl = document.getElementById(`both-verdict-${prefix}`);
        const confEl = document.getElementById(`both-conf-${prefix}`);
        const card   = document.getElementById(`result-both-${prefix}`);

        if (verdEl) {
            verdEl.textContent = meta.icon + ' ' + (meta.text || modelData.label || 'N/A');
            verdEl.style.color = meta.color;
        }
        if (confEl) {
            confEl.textContent = modelData.error
                ? 'Model tidak tersedia'
                : `Confidence: ${toPercent(modelData.confidence || 0, 2)}`;
        }
        if (card) card.style.borderColor = meta.color + '40';
    }

    fillBothCard('mbert', mbert);
    fillBothCard('mbart', mbart);

    if (resultContent) resultContent.style.display = 'none';
    if (resultPlaceholder) resultPlaceholder.style.display = 'none';
    if (resultBoth) resultBoth.style.display = 'flex';
}

/* ================================================================
   5. COMPARE TAB — Model Comparison Charts
================================================================ */
let chartCompare = null;
let chartRadar   = null;
let compareLoaded = false;

async function initCompareTab() {
    if (compareLoaded) return;

    // Load comparison data
    try {
        const resp = await fetch('/api/model-comparison', {
            method: 'GET',
            credentials: 'same-origin'
        });

        if (!resp.ok) throw new Error('Server error');

        const data = await resp.json();
        renderComparisonData(data);
        compareLoaded = true;
    } catch (err) {
        console.error('Failed to load comparison data');
        const mc = document.getElementById('mc-loading');
        if (mc) mc.textContent = 'Data belum tersedia. Jalankan notebook terlebih dahulu.';
    }

    // Setup image gallery buttons
    setupImageGallery();
}

function renderComparisonData(data) {
    const comparison = data.comparison || [];
    const bestModel  = data.best_model || '—';

    // Loading card ko
    const mcLoading = document.getElementById('mc-loading');
    if (mcLoading) mcLoading.parentNode.removeChild(mcLoading);

    // Metrics Overview Cards
    const metricsOverview = document.getElementById('metrics-overview');
    if (metricsOverview && comparison.length > 0) {
        metricsOverview.replaceChildren();

        const metricKeys = ['Accuracy', 'Precision', 'Recall', 'F1-Score'];
        const colorMap = {
            'mBERT': '#5B52D5',
            'mBART': '#D94867'
        };

        comparison.forEach(row => {
            const mName = row.Model || '';
            const mColor = colorMap[mName] || '#5B52D5';

            metricKeys.forEach(key => {
                const val = parseFloat(row[key] || 0);
                const card = createEl('div', { className: 'metric-card' });

                const modelEl = createEl('div', { className: 'metric-model', text: mName });
                modelEl.style.color = mColor;

                const nameEl  = createEl('div', { className: 'metric-name', text: key });
                const valEl   = createEl('div', { className: 'metric-value', text: toPercent(val, 2) });
                valEl.style.color = mColor;

                card.appendChild(modelEl);
                card.appendChild(nameEl);
                card.appendChild(valEl);
                metricsOverview.appendChild(card);
            });
        });
    }

    // Build chart data
    if (comparison.length >= 1) {
        const metrics   = ['Accuracy', 'Precision', 'Recall', 'F1-Score'];
        const datasets  = comparison.map((row, i) => ({
            label: row.Model,
            data:  metrics.map(m => parseFloat(row[m] || 0)),
            backgroundColor: i === 0 ? 'rgba(91,82,213,0.75)' : 'rgba(217,72,103,0.75)',
            borderColor:     i === 0 ? '#5B52D5' : '#D94867',
            borderWidth: 2,
            borderRadius: 6,
        }));

        renderBarChart(metrics, datasets);
        renderRadarChart(metrics, comparison);
    }

    // Table
    const tbody = document.getElementById('comparison-tbody');
    if (tbody && comparison.length > 0) {
        tbody.replaceChildren();

        comparison.forEach(row => {
            const isBest = row.Model === bestModel;
            const tr = createEl('tr', { className: isBest ? 'best-row' : '' });

            const cells = ['Model', 'Accuracy', 'Precision', 'Recall', 'F1-Score'];
            cells.forEach(key => {
                const td = createEl('td');
                if (key === 'Model') {
                    const text = isBest ? '🏆 ' + row[key] : row[key];
                    td.textContent = text;
                } else {
                    const val = parseFloat(row[key] || 0);
                    td.textContent = toPercent(val, 4);
                }
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
    }

    // Best model badge
    const badge = document.getElementById('best-model-badge');
    if (badge) badge.textContent = '🏆 Best: ' + bestModel;
}

function renderBarChart(labels, datasets) {
    const canvas = document.getElementById('chart-comparison');
    if (!canvas) return;

    if (chartCompare) {
        chartCompare.destroy();
        chartCompare = null;
    }

    chartCompare = new Chart(canvas, {
        type: 'bar',
        data: { labels, datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: '#4B5563', font: { size: 12 } }
                },
                tooltip: {
                    callbacks: {
                        label: ctx => ` ${ctx.dataset.label}: ${toPercent(ctx.raw, 4)}`
                    }
                }
            },
            scales: {
                x: {
                    ticks: { color: '#4B5563' },
                    grid:  { color: 'rgba(31,41,55,0.08)' }
                },
                y: {
                    min: 0, max: 1,
                    ticks: {
                        color: '#4B5563',
                        callback: v => (v * 100).toFixed(0) + '%'
                    },
                    grid: { color: 'rgba(31,41,55,0.08)' }
                }
            }
        }
    });
}

function renderRadarChart(labels, comparison) {
    const canvas = document.getElementById('chart-radar');
    if (!canvas) return;

    if (chartRadar) {
        chartRadar.destroy();
        chartRadar = null;
    }

    const datasets = comparison.map((row, i) => ({
        label: row.Model,
        data:  labels.map(l => parseFloat(row[l] || 0)),
        backgroundColor: i === 0 ? 'rgba(91,82,213,0.2)' : 'rgba(217,72,103,0.2)',
        borderColor:     i === 0 ? '#5B52D5' : '#D94867',
        borderWidth: 2,
        pointBackgroundColor: i === 0 ? '#5B52D5' : '#D94867',
    }));

    chartRadar = new Chart(canvas, {
        type: 'radar',
        data: { labels, datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { labels: { color: '#4B5563' } }
            },
            scales: {
                r: {
                    min: 0, max: 1,
                    ticks: { color: '#4B5563', backdropColor: 'transparent' },
                    grid: { color: 'rgba(31,41,55,0.1)' },
                    angleLines: { color: 'rgba(31,41,55,0.1)' },
                    pointLabels: { color: '#4B5563', font: { size: 11 } }
                }
            }
        }
    });
}

function setupImageGallery() {
    const galleryBtns = document.querySelectorAll('.img-gallery-btn[data-img]');
    const modal       = document.getElementById('img-modal');
    const modalImg    = document.getElementById('img-modal-img');
    const closeBtn    = document.getElementById('img-modal-close');
    const backdrop    = document.getElementById('img-modal-backdrop');

    function openModal(imgName) {
        if (!modal || !modalImg) return;
        // URL dibangun dari whitelist nama file di backend, bukan user input langsung
        modalImg.setAttribute('src', `/api/output-image/${encodeURIComponent(imgName)}`);
        modalImg.setAttribute('alt', imgName.replace(/_/g, ' ').replace('.png', ''));
        modal.removeAttribute('hidden');
        document.body.style.overflow = 'hidden';
        if (closeBtn) closeBtn.focus();
    }

    function closeModal() {
        if (modal) modal.setAttribute('hidden', '');
        document.body.style.overflow = '';
    }

    galleryBtns.forEach(btn => {
        btn.addEventListener('click', () => openModal(btn.getAttribute('data-img')));
    });

    if (closeBtn) closeBtn.addEventListener('click', closeModal);
    if (backdrop)  backdrop.addEventListener('click', closeModal);

    // Keyboard: ESC to close
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && modal && !modal.hasAttribute('hidden')) closeModal();
    });
}

/* ================================================================
   6. SNA TAB
================================================================ */
let snaLoaded = false;

async function initSnaTab() {
    if (snaLoaded) return;

    // Load network graph image
    loadSnaImage('sna_network_graph.png',     'sna-graph-img',       'sna-graph-placeholder');
    loadSnaImage('sna_centrality_analysis.png', 'sna-centrality-img', 'sna-centrality-placeholder');

    // Load SNA actors data
    try {
        const resp = await fetch('/api/sna-data', {
            method: 'GET',
            credentials: 'same-origin'
        });

        if (!resp.ok) throw new Error('SNA data not available');

        const data = await resp.json();
        renderSnaData(data);
        snaLoaded = true;
    } catch (err) {
        console.error('Failed to load SNA data');
        const tbody = document.getElementById('sna-actors-tbody');
        if (tbody) {
            tbody.replaceChildren();
            const tr = createEl('tr');
            const td = createEl('td', { text: 'Data SNA belum tersedia. Jalankan notebook terlebih dahulu.' });
            td.setAttribute('colspan', '6');
            td.style.textAlign = 'center';
            td.style.padding = '2rem';
            td.style.color = 'var(--text-muted)';
            tr.appendChild(td);
            tbody.appendChild(tr);
        }
    }

    // Load SNA config info
    try {
        const resp = await fetch('/api/model-comparison', { method: 'GET', credentials: 'same-origin' });
        if (resp.ok) {
            const data = await resp.json();
            if (data.sna_info) renderSnaInfoCards(data.sna_info);
        }
    } catch (_) {}
}

function loadSnaImage(imgName, imgId, placeholderId) {
    const img     = document.getElementById(imgId);
    const holder  = document.getElementById(placeholderId);
    if (!img) return;

    img.setAttribute('src', `/api/output-image/${encodeURIComponent(imgName)}`);
    img.onload = () => {
        img.style.display = 'block';
        if (holder) holder.style.display = 'none';
    };
    img.onerror = () => {
        if (holder) {
            holder.replaceChildren();
            const icon = createEl('i');
            icon.className = 'fas fa-image-slash';
            icon.style.fontSize = '2.5rem';
            icon.style.color = 'var(--text-muted)';
            const p = createEl('p', { text: 'Gambar belum tersedia. Jalankan notebook terlebih dahulu.' });
            p.style.color = 'var(--text-muted)';
            holder.appendChild(icon);
            holder.appendChild(p);
        }
    };
}

function renderSnaInfoCards(snaInfo) {
    const nodes   = document.getElementById('sna-val-nodes');
    const edges   = document.getElementById('sna-val-edges');
    const density = document.getElementById('sna-val-density');
    const dominant = document.getElementById('sna-val-dominant');

    if (nodes)   nodes.textContent   = (snaInfo.num_nodes || '—').toLocaleString();
    if (edges)   edges.textContent   = (snaInfo.num_edges || '—').toLocaleString();
    if (density) density.textContent = snaInfo.density ? parseFloat(snaInfo.density).toFixed(4) : '—';
}

function renderSnaData(data) {
    const actors = data.top_actors || [];
    const tbody  = document.getElementById('sna-actors-tbody');
    if (!tbody) return;

    tbody.replaceChildren();

    if (actors.length === 0) {
        const tr = createEl('tr');
        const td = createEl('td', { text: 'Tidak ada data aktor.' });
        td.setAttribute('colspan', '6');
        td.style.textAlign = 'center';
        td.style.padding = '1.5rem';
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
    }

    // Update dominan aktor card
    const domCard = document.getElementById('sna-val-dominant');
    if (domCard && actors[0]) {
        domCard.textContent = actors[0].node;
    }

    actors.forEach((actor, idx) => {
        const meta = LABEL_META[actor.dominant_category] || { color: '#888', text: actor.dominant_category };
        const tr = createEl('tr');
        if (idx === 0) tr.style.background = 'rgba(255,215,0,0.04)';

        // Rank
        const tdRank = createEl('td', { text: idx === 0 ? '🏆 1' : String(idx + 1) });

        // Node ID (data sudah di-escape oleh backend dengan html.escape)
        const tdNode = createEl('td', { text: actor.node });
        tdNode.style.fontFamily = 'var(--font-mono)';
        tdNode.style.fontSize = '0.78rem';

        // Category badge
        const tdCat = createEl('td');
        const badge = createEl('span', { className: 'cat-badge', text: meta.text || actor.dominant_category });
        badge.style.background = (meta.bg || 'rgba(128,128,128,0.1)');
        badge.style.color      = meta.color || '#888';
        tdCat.appendChild(badge);

        // Scores
        const tdScore = createEl('td', { text: parseFloat(actor.dominance_score || 0).toFixed(4) });
        const tdPR    = createEl('td', { text: parseFloat(actor.pagerank || 0).toFixed(4) });
        const tdBetw  = createEl('td', { text: parseFloat(actor.betweenness_centrality || 0).toFixed(4) });

        tr.appendChild(tdRank);
        tr.appendChild(tdNode);
        tr.appendChild(tdCat);
        tr.appendChild(tdScore);
        tr.appendChild(tdPR);
        tr.appendChild(tdBetw);
        tbody.appendChild(tr);
    });
}

/* ================================================================
   7. BATCH CSV TAB
================================================================ */
let batchChart = null;

async function initBatchCsrfToken() {
    // Ambil CSRF token dari meta tag (sudah di-render oleh Flask)
    const token = getCsrfToken() || await fetchCsrfToken();
    const input = document.getElementById('batch-csrf');
    if (input && token) input.value = token;
}

function initBatchTab() {
    const dropzone   = document.getElementById('upload-dropzone');
    const fileInput  = document.getElementById('csv-file-input');
    const form       = document.getElementById('batch-form');
    const btnAnalyze = document.getElementById('btn-batch-analyze');
    const btnText    = document.getElementById('batch-btn-text');
    const spinner    = document.getElementById('batch-spinner');
    const fileInfo   = document.getElementById('file-info');
    const fileInfoName = document.getElementById('file-info-name');
    const fileInfoSize = document.getElementById('file-info-size');

    let selectedFile = null;

    // Dropzone click
    if (dropzone) {
        dropzone.addEventListener('click', () => fileInput && fileInput.click());
        dropzone.addEventListener('keydown', e => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                fileInput && fileInput.click();
            }
        });

        // Drag events
        dropzone.addEventListener('dragover', e => {
            e.preventDefault();
            dropzone.classList.add('drag-over');
        });
        dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag-over'));
        dropzone.addEventListener('drop', e => {
            e.preventDefault();
            dropzone.classList.remove('drag-over');
            const files = e.dataTransfer.files;
            if (files.length > 0) handleFileSelection(files[0]);
        });
    }

    // File input change
    if (fileInput) {
        fileInput.addEventListener('change', () => {
            if (fileInput.files.length > 0) handleFileSelection(fileInput.files[0]);
        });
    }

    function handleFileSelection(file) {
        // Validasi ekstensi di frontend (double check, server juga validasi)
        if (!file.name.toLowerCase().endsWith('.csv')) {
            showToast('Hanya file CSV yang diizinkan.', 'error');
            return;
        }
        if (file.size > 10 * 1024 * 1024) {
            showToast('Ukuran file melebihi 10MB.', 'error');
            return;
        }

        selectedFile = file;

        // Show file info (escape nama file untuk keamanan tampilan)
        if (fileInfoName) fileInfoName.textContent = file.name; // textContent = aman
        if (fileInfoSize) fileInfoSize.textContent = formatFileSize(file.size);
        if (fileInfo) fileInfo.style.display = 'flex';

        // Enable button
        if (btnAnalyze) {
            btnAnalyze.disabled = false;
            if (btnText) btnText.textContent = 'Mulai Analisis Batch';
        }
    }

    // Form submit
    if (form) {
        form.addEventListener('submit', async (e) => {
            e.preventDefault();

            if (!selectedFile) {
                showToast('Pilih file CSV terlebih dahulu.', 'error');
                return;
            }

            if (btnAnalyze) btnAnalyze.disabled = true;
            if (btnText) btnText.textContent = 'Menganalisis...';
            if (spinner) spinner.style.display = 'inline-flex';

            try {
                const formData = new FormData(form);
                formData.set('file', selectedFile);

                const csrfToken = await fetchCsrfToken();
                formData.set('csrf_token', csrfToken);

                const resp = await fetch('/api/analyze-csv', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body: formData
                });

                if (!resp.ok) {
                    const err = await resp.json().catch(() => ({}));
                    showToast(err.error || 'Gagal menganalisis file.', 'error');
                    return;
                }

                const data = await resp.json();
                renderBatchResults(data);
                showToast(`Analisis selesai! ${data.total_analyzed} teks diproses.`, 'success');

            } catch (err) {
                console.error('Batch analysis failed');
                showToast('Gagal terhubung ke server.', 'error');
            } finally {
                if (btnAnalyze) btnAnalyze.disabled = false;
                if (btnText) btnText.textContent = 'Analisis Ulang';
                if (spinner) spinner.style.display = 'none';
            }
        });
    }
}

function renderBatchResults(data) {
    const placeholder = document.getElementById('batch-placeholder');
    const results     = document.getElementById('batch-results');

    if (placeholder) placeholder.style.display = 'none';
    if (results) results.style.display = 'block';

    // Summary stats
    const bsSafe   = document.getElementById('bs-safe');
    const bsDanger = document.getElementById('bs-danger');
    const bsTotal  = document.getElementById('bs-total');
    if (bsSafe)   bsSafe.textContent   = data.safe_count || 0;
    if (bsDanger) bsDanger.textContent = data.bullying_count || 0;
    if (bsTotal)  bsTotal.textContent  = data.total_analyzed || 0;

    // Category chart
    const categoryData = data.category_counts || {};
    renderBatchChart(categoryData);

    // Results table
    const tbody = document.getElementById('batch-results-tbody');
    if (tbody) {
        tbody.replaceChildren();

        const rows = data.results || [];
        rows.forEach((row, idx) => {
            const meta = LABEL_META[row.label] || { color: '#888', text: row.label };
            const tr = createEl('tr');

            const tdNum  = createEl('td', { text: String(idx + 1) });
            tdNum.style.color = 'var(--text-muted)';

            // Text preview — textContent adalah aman dari XSS
            const tdText = createEl('td', { text: row.text || '—' });
            tdText.style.fontSize = '0.78rem';
            tdText.style.maxWidth = '200px';
            tdText.style.overflow = 'hidden';
            tdText.style.textOverflow = 'ellipsis';
            tdText.style.whiteSpace = 'nowrap';

            // Category badge
            const tdCat = createEl('td');
            const badge = createEl('span', { className: 'cat-badge', text: meta.text || row.label });
            badge.style.background = (LABEL_META[row.label] || {}).bg || 'rgba(128,128,128,0.1)';
            badge.style.color      = meta.color || '#888';
            tdCat.appendChild(badge);

            const tdConf = createEl('td', {
                text: toPercent(row.confidence || 0, 1),
                className: 'score-pct'
            });
            tdConf.style.textAlign = 'left';

            const tdStatus = createEl('td');
            const statusSpan = createEl('span');
            if (row.is_bullying) {
                statusSpan.textContent = '⚠️ Bullying';
                statusSpan.className = 'status-bully';
            } else {
                statusSpan.textContent = '✅ Aman';
                statusSpan.className = 'status-safe';
            }
            tdStatus.appendChild(statusSpan);

            tr.appendChild(tdNum);
            tr.appendChild(tdText);
            tr.appendChild(tdCat);
            tr.appendChild(tdConf);
            tr.appendChild(tdStatus);
            tbody.appendChild(tr);
        });
    }
}

function renderBatchChart(categoryData) {
    const canvas = document.getElementById('batch-chart');
    if (!canvas) return;

    if (batchChart) {
        batchChart.destroy();
        batchChart = null;
    }

    const labels = Object.keys(categoryData).map(k => LABEL_META[k]?.text || k);
    const values = Object.values(categoryData);
    const colors = Object.keys(categoryData).map(k => LABEL_META[k]?.color || '#888');

    batchChart = new Chart(canvas, {
        type: 'doughnut',
        data: {
            labels,
            datasets: [{
                data: values,
                backgroundColor: colors.map(c => c + 'BB'),
                borderColor: colors,
                borderWidth: 2,
                hoverOffset: 8,
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '60%',
            plugins: {
                legend: {
                    position: 'right',
                    labels: { color: '#4B5563', font: { size: 11 }, padding: 12 }
                },
                tooltip: {
                    callbacks: {
                        label: ctx => ` ${ctx.label}: ${ctx.raw} tweet`
                    }
                }
            }
        }
    });
}

/* ================================================================
   8. INIT — Main Entry Point
================================================================ */
document.addEventListener('DOMContentLoaded', () => {
    // Initialize semua komponen
    initNavigation();
    initDetectTab();
    initBatchTab();

    // Hero number counter animation
    animateStatNumbers();

    // Accessibility: Jangan print data sensitif ke console
    // TODO(security): Pastikan console.log tidak berisi data user di production
});

/** Counter animation untuk hero stats */
function animateStatNumbers() {
    // Stat utama sudah di-render oleh Jinja2
    // Kita hanya tambahkan efek visual
}
