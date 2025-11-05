from datetime import datetime
from flask import Flask, render_template, jsonify, send_file
from pathlib import Path

from monitor import read_summary, LOG_FILE, SECURE_DIR, compute_current_counts

ROOT = Path(__file__).parent.resolve()
app = Flask(__name__)


def format_dt(dt: datetime | None) -> str:
    if not dt:
        return "(belum ada)"
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def _find_gif() -> Path | None:
    # Try common locations for a user-provided .gif
    # 1) project root
    for p in ROOT.glob('*.gif'):
        return p
    # 2) static folder
    for p in (ROOT / 'static').glob('*.gif'):
        return p
    # 3) any gif under project (skip hidden/venv folders heuristically)
    for p in ROOT.rglob('*.gif'):
        parts = {s.lower() for s in p.parts}
        if any(x in parts for x in {'.venv', 'venv', '__pycache__'}):
            continue
        return p
    return None


GIF_FILE: Path | None = _find_gif()


@app.route('/')
def index():
    # Render initial page; dynamic updates will be pulled via JS from /api/summary
    # Get live counts from filesystem vs baseline
    safe, corrupted, unknown = compute_current_counts(SECURE_DIR)
    # For recent logs and last anomaly, still refer to the log file
    _safe_log, _cor_log, last_anomaly, recent = read_summary(LOG_FILE)
    recent_display = [
        {'time': r[0].strftime('%Y-%m-%d %H:%M:%S'), 'level': r[1], 'msg': r[2]}
        for r in recent
    ]
    return render_template(
        'index.html',
        safe=safe,
        corrupted=corrupted,
        unknown=unknown,
        last_anomaly=format_dt(last_anomaly),
        recent=recent_display,
        has_gif=bool(GIF_FILE),
    )


@app.get('/api/summary')
def api_summary():
    # Live counts from filesystem
    safe, corrupted, unknown = compute_current_counts(SECURE_DIR)
    # Last anomaly + recent from logs
    _s, _c, last_anomaly, recent = read_summary(LOG_FILE)
    return jsonify({
        'safe': safe,
        'corrupted': corrupted,
        'unknown': unknown,
        'last_anomaly': format_dt(last_anomaly),
        'recent': [
            {'time': r[0].strftime('%Y-%m-%d %H:%M:%S'), 'level': r[1], 'msg': r[2]}
            for r in recent
        ],
    })


@app.get('/gif')
def serve_gif():
    if GIF_FILE and GIF_FILE.exists():
        return send_file(GIF_FILE, mimetype='image/gif')
    return ('', 204)


if __name__ == '__main__':
    # Use host=0.0.0.0 to allow access from other devices if needed
    app.run(host='127.0.0.1', port=5000, debug=True)
