(function () {
    'use strict';

    var IC = {
        globe: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
        wifi: '<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>',
        monitor: '<rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
        cpu: '<rect x="4" y="4" width="16" height="16" rx="2" ry="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>',
        zap: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
        sliders: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
        unlock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
        user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
        key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
        play: '<polygon points="5 3 19 12 5 21 5 3"/>',
        cursor: '<path d="M3 3l7.07 16.97 2.51-7.39 7.39-2.51L3 3z"/>',
        expand: '<path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/>',
        square: '<rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>',
        eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
        eyeOff: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
        alertT: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
        lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        edit: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>',
        alertO: '<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
        xCircle: '<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>',
        clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
        power: '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>'
    };

    function isvg(key, size) {
        return '<svg viewBox="0 0 24 24" width="' + size + '" height="' + size + '" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (IC[key] || '') + '</svg>';
    }

    var GIC = { AV: 'globe', AC: 'sliders', PR: 'user', UI: 'cursor', S: 'expand', C: 'eye', I: 'lock', A: 'power' };

    var METRICS = [
        { key: 'AV', en: 'Attack Vector', id: 'Vektor Serangan', options: [
            { v: 'N', en: 'Network', id: 'Jaringan', ic: 'globe', level: 'critical', descEn: 'Remotely exploitable over the network.', desc: 'Bisa diserang dari jaringan / internet.' },
            { v: 'A', en: 'Adjacent', id: 'Berdekatan', ic: 'wifi', level: 'high', descEn: 'Must be on the same network.', desc: 'Harus di jaringan yang sama.' },
            { v: 'L', en: 'Local', id: 'Lokal', ic: 'monitor', level: 'medium', descEn: 'Via system login (local / SSH), not physical.', desc: 'Lewat login sistem (lokal / SSH), bukan fisik.' },
            { v: 'P', en: 'Physical', id: 'Fisik', ic: 'cpu', level: 'low', descEn: 'Requires physical manipulation (e.g., USB).', desc: 'Butuh manipulasi fisik (mis. USB, dll).' }
        ]},
        { key: 'AC', en: 'Attack Complexity', id: 'Kompleksitas Serangan', options: [
            { v: 'L', en: 'Low', id: 'Rendah', ic: 'zap', level: 'critical', descEn: 'No special conditions, so the attacker can succeed repeatedly.', desc: 'Tidak butuh kondisi khusus sehingga penyerang bisa berhasil berulang kali.' },
            { v: 'H', en: 'High', id: 'Tinggi', ic: 'sliders', level: 'low', descEn: 'Requires special preparation, succeeding only under conditions the attacker cannot control.', desc: 'Butuh persiapan khusus sehingga berhasil hanya pada kondisi tertentu di luar kendali penyerang.' }
        ]},
        { key: 'PR', en: 'Privileges Required', id: 'Hak Akses', options: [
            { v: 'N', en: 'None', id: 'Tanpa', ic: 'unlock', level: 'critical', descEn: 'No account needed.', desc: 'Tidak butuh akun.' },
            { v: 'L', en: 'Low', id: 'Rendah', ic: 'user', level: 'medium', descEn: 'Standard user account.', desc: 'Akun pengguna biasa.' },
            { v: 'H', en: 'High', id: 'Tinggi', ic: 'key', level: 'low', descEn: 'Admin / root account.', desc: 'Akun admin / root.' }
        ]},
        { key: 'UI', en: 'User Interaction', id: 'Interaksi Pengguna', options: [
            { v: 'N', en: 'None', id: 'Tanpa', ic: 'play', level: 'critical', descEn: 'No user interaction.', desc: 'Tanpa interaksi pengguna.' },
            { v: 'R', en: 'Required', id: 'Dibutuhkan', ic: 'cursor', level: 'low', descEn: 'User must click / open.', desc: 'Pengguna harus klik / buka.' }
        ]},
        { key: 'S', en: 'Scope', id: 'Cakupan', options: [
            { v: 'C', en: 'Changed', id: 'Berubah', ic: 'expand', level: 'critical', descEn: 'May spread to other components.', desc: 'Bisa menyebar ke komponen lain.' },
            { v: 'U', en: 'Unchanged', id: 'Tetap', ic: 'square', level: 'low', descEn: 'Only this component.', desc: 'Hanya komponen itu.' }
        ]},
        { key: 'C', en: 'Confidentiality', id: 'Kerahasiaan', options: [
            { v: 'H', en: 'High', id: 'Tinggi', ic: 'alertT', level: 'critical', descEn: 'All critical data is disclosed.', desc: 'Semua data penting bocor.' },
            { v: 'L', en: 'Low', id: 'Rendah', ic: 'eye', level: 'medium', descEn: 'Some data disclosed, but not all critical.', desc: 'Beberapa data bocor, tapi tidak semuanya kritis.' },
            { v: 'N', en: 'None', id: 'Tanpa', ic: 'eyeOff', level: 'low', descEn: 'No data is disclosed.', desc: 'Tidak ada data bocor.' }
        ]},
        { key: 'I', en: 'Integrity', id: 'Integritas', options: [
            { v: 'H', en: 'High', id: 'Tinggi', ic: 'alertO', level: 'critical', descEn: 'All data modifiable.', desc: 'Semua data bisa diubah.' },
            { v: 'L', en: 'Low', id: 'Rendah', ic: 'edit', level: 'medium', descEn: 'Partial modification.', desc: 'Sebagian data bisa diubah.' },
            { v: 'N', en: 'None', id: 'Tanpa', ic: 'lock', level: 'low', descEn: 'No modification.', desc: 'Data tidak bisa diubah.' }
        ]},
        { key: 'A', en: 'Availability', id: 'Ketersediaan', options: [
            { v: 'H', en: 'High', id: 'Tinggi', ic: 'xCircle', level: 'critical', descEn: 'Total denial of service.', desc: 'Mati total, tidak bisa diakses.' },
            { v: 'L', en: 'Low', id: 'Rendah', ic: 'clock', level: 'medium', descEn: 'Reduced performance.', desc: 'Sistem melambat sesaat.' },
            { v: 'N', en: 'None', id: 'Tanpa', ic: 'power', level: 'low', descEn: 'Normal operation.', desc: 'Tetap berjalan normal.' }
        ]}
    ];

    var KEYS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

    var W = {
        AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.20 },
        AC: { L: 0.77, H: 0.44 },
        PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.50 } },
        UI: { N: 0.85, R: 0.62 },
        S: { U: 6.42, C: 7.52 },
        C: { N: 0, L: 0.22, H: 0.56 },
        I: { N: 0, L: 0.22, H: 0.56 },
        A: { N: 0, L: 0.22, H: 0.56 }
    };

    var SEV = [
        { en: 'None', id: 'Tidak Ada', min: 0, max: 0, c: '#34d399' },
        { en: 'Low', id: 'Rendah', min: 0.1, max: 3.9, c: '#facc15' },
        { en: 'Medium', id: 'Sedang', min: 4.0, max: 6.9, c: '#f97316' },
        { en: 'High', id: 'Tinggi', min: 7.0, max: 8.9, c: '#ef4444' },
        { en: 'Critical', id: 'Kritis', min: 9.0, max: 10.0, c: '#dc2626' }
    ];

    var sel = {};

    function rgba(hex, a) {
        var n = parseInt(hex.slice(1), 16);
        return 'rgba(' + (n >> 16 & 255) + ',' + (n >> 8 & 255) + ',' + (n & 255) + ',' + a + ')';
    }

    function roundUp1(n) {
        var k = Math.round(n * 100000);
        return (k % 10000 === 0) ? k / 100000 : (Math.floor(k / 10000) + 1) / 10;
    }

    function compute() {
        for (var i = 0; i < KEYS.length; i++) if (sel[KEYS[i]] === undefined) return null;
        var c = W.C[sel.C], ii = W.I[sel.I], a = W.A[sel.A];
        var iss = 1 - ((1 - c) * (1 - ii) * (1 - a));
        var impact = (sel.S === 'U') ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
        if (impact <= 0) return 0;
        var exp = 8.22 * W.AV[sel.AV] * W.AC[sel.AC] * W.PR[sel.S][sel.PR] * W.UI[sel.UI];
        var base = (sel.S === 'U') ? Math.min(exp + impact, 10) : Math.min(1.08 * (exp + impact), 10);
        return Math.round(roundUp1(base) * 10) / 10;
    }

    function sevOf(s) {
        for (var i = 0; i < SEV.length; i++) if (s >= SEV[i].min && s <= SEV[i].max) return SEV[i];
        return null;
    }

    function buildVector() {
        return 'CVSS:3.1/' + KEYS.map(function (k) { return k + ':' + (sel[k] !== undefined ? sel[k] : '_'); }).join('/');
    }

    function parseVector(v) {
        var m = {};
        (v || '').split('/').forEach(function (p) {
            var x = p.indexOf(':');
            if (x < 0) return;
            var k = p.slice(0, x).trim(), val = p.slice(x + 1).trim();
            if (KEYS.indexOf(k) >= 0) m[k] = val;
        });
        return m;
    }

    function render() {
        var html = '';
        METRICS.forEach(function (m) {
            html += '<div class="metric" data-key="' + m.key + '">';
            html += '<div class="metric-head"><span class="metric-icon">' + isvg(GIC[m.key], 18) + '</span>';
            html += '<div class="metric-title"><span class="metric-name">' + m.en + '</span>';
            html += '<span class="metric-sub">' + m.id + '<em>' + m.key + '</em></span></div></div>';
            html += '<div class="options">';
            m.options.forEach(function (o) {
                html += '<label class="opt lvl-' + o.level + '">';
                html += '<input type="radio" name="' + m.key + '" value="' + o.v + '">';
                html += '<span class="opt-body">';
                html += '<span class="opt-icon">' + isvg(o.ic, 16) + '</span>';
                html += '<span class="opt-text"><span class="opt-name">' + o.en + '<span class="opt-id">' + o.id + '</span></span>';
                html += '<span class="opt-desc-en">' + o.descEn + '</span>';
                html += '<span class="opt-desc">' + o.desc + '</span></span>';
                html += '<span class="opt-badge">' + o.v + '</span>';
                html += '</span></label>';
            });
            html += '</div></div>';
        });
        document.getElementById('metrics').innerHTML = html;
    }

    function syncHash(vec) {
        var path = location.pathname.replace(/\/+$/, '') || '/';
        try { history.replaceState(null, '', path + '#' + vec); } catch (e) { location.hash = '#' + vec; }
    }

    function update() {
        var score = compute();
        var vec = buildVector();
        var scoreEl = document.getElementById('score');
        var sevEl = document.getElementById('severity');
        var fillEl = document.getElementById('gaugeFill');
        document.getElementById('vector').textContent = vec;

        if (score === null) {
            scoreEl.textContent = '\u2014';
            scoreEl.style.color = '';
            sevEl.textContent = 'Incomplete';
            sevEl.style.color = ''; sevEl.style.background = ''; sevEl.style.borderColor = '';
            fillEl.style.width = '0%'; fillEl.style.background = '';
        } else {
            var s = sevOf(score);
            scoreEl.textContent = score.toFixed(1);
            scoreEl.style.color = s.c;
            sevEl.textContent = s.en;
            sevEl.style.color = s.c;
            sevEl.style.background = rgba(s.c, .14);
            sevEl.style.borderColor = rgba(s.c, .42);
            fillEl.style.width = (score * 10) + '%';
            fillEl.style.background = s.c;
        }
        syncHash(vec);
    }

    function applyVector(v) {
        var m = parseVector(v);
        METRICS.forEach(function (g) {
            var val = m[g.key];
            if (val === undefined) return;
            var o = g.options.filter(function (x) { return x.v === val; })[0];
            if (!o) return;
            sel[g.key] = val;
            var input = document.querySelector('input[name="' + g.key + '"][value="' + val + '"]');
            if (input) input.checked = true;
        });
    }

    function copyText(text, cb) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(cb, cb);
        } else {
            var ta = document.createElement('textarea');
            ta.value = text; document.body.appendChild(ta); ta.select();
            try { document.execCommand('copy'); } catch (e) {}
            document.body.removeChild(ta);
            cb();
        }
    }

    document.addEventListener('DOMContentLoaded', function () {
        render();

        document.getElementById('metrics').addEventListener('change', function (e) {
            if (e.target.type !== 'radio') return;
            sel[e.target.name] = e.target.value;
            update();
        });

        var copyBtn = document.getElementById('copyBtn');
        copyBtn.addEventListener('click', function () {
            copyText(buildVector(), function () {
                var span = copyBtn.querySelector('span');
                copyBtn.classList.add('copied');
                span.textContent = 'Tersalin!';
                setTimeout(function () {
                    copyBtn.classList.remove('copied');
                    span.textContent = 'Salin';
                }, 1300);
            });
        });

        document.getElementById('score').addEventListener('click', function () {
            var vec = buildVector();
            copyText(vec, function () {
                var v = document.getElementById('vector');
                v.textContent = '\u2713 Tersalin!';
                v.style.color = '#34d399';
                setTimeout(function () { v.style.color = ''; v.textContent = vec; }, 1200);
            });
        });

        window.addEventListener('hashchange', applyHash);

        applyHash();
    });

    function applyHash() {
        var h = location.hash ? location.hash.slice(1) : '';
        if (h) { try { h = decodeURIComponent(h); } catch (e) {} }
        sel = {};
        document.querySelectorAll('.options input[type="radio"]').forEach(function (r) { r.checked = false; });
        if (h) { applyVector(h); }
        update();
    }
})();