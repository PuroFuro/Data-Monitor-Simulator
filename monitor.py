import argparse
import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Tuple, List

# Paths
ROOT = Path(__file__).parent.resolve()
SECURE_DIR = ROOT / "secure_files"
HASH_DB = ROOT / "hash_db.json"
LOG_FILE = ROOT / "security.log"

# Custom ALERT level
ALERT_LEVEL_NUM = 45
logging.addLevelName(ALERT_LEVEL_NUM, "ALERT")

def alert(self, message, *args, **kwargs):
    if self.isEnabledFor(ALERT_LEVEL_NUM):
        self._log(ALERT_LEVEL_NUM, message, args, **kwargs)

logging.Logger.alert = alert  # type: ignore[attr-defined]


def setup_logger() -> logging.Logger:
    logger = logging.getLogger("security_monitor")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # Clear existing handlers to prevent duplicate logs in long sessions
    if logger.handlers:
        logger.handlers.clear()

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s: %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
    handler.setFormatter(formatter)
    logger.addHandler(handler)

    # Also log to console for visibility
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    logger.addHandler(console)

    return logger


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


def load_baseline() -> Dict[str, str]:
    if not HASH_DB.exists():
        return {}
    try:
        with HASH_DB.open('r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {}
        return {str(k): str(v) for k, v in data.items()}
    except Exception:
        return {}


def save_baseline(baseline: Dict[str, str]) -> None:
    with HASH_DB.open('w', encoding='utf-8') as f:
        json.dump(baseline, f, indent=2, ensure_ascii=False)


def build_current_index(directory: Path) -> Dict[str, str]:
    directory = directory.resolve()
    index: Dict[str, str] = {}
    for root, _, files in os.walk(directory):
        for name in files:
            p = Path(root) / name
            rel = p.relative_to(directory)
            rel_str = rel.as_posix()
            try:
                index[rel_str] = sha256_file(p)
            except Exception:
                # Skip unreadable files
                continue
    return index


def init_baseline(directory: Path, logger: logging.Logger) -> None:
    if not directory.exists():
        directory.mkdir(parents=True, exist_ok=True)
    current = build_current_index(directory)
    save_baseline(current)
    logger.info(f'Baseline initialized with {len(current)} file(s).')


def scan_once(directory: Path, logger: logging.Logger, simulate_alerts_to_console: bool = True) -> Tuple[int, int, int]:
    """Scan directory once against baseline.

    Returns tuple: (ok_count, changed_count, alert_count)
    """
    baseline = load_baseline()
    current = build_current_index(directory)

    ok = changed = alerts = 0

    # Added files (unknown)
    for rel in sorted(set(current.keys()) - set(baseline.keys())):
        msg = f'Unknown file "{rel}" detected.'
        logger.alert(msg)
        if simulate_alerts_to_console:
            print(f'ALERT: {msg}')
        alerts += 1

    # Deleted files
    for rel in sorted(set(baseline.keys()) - set(current.keys())):
        msg = f'File "{rel}" missing/deleted.'
        logger.alert(msg)
        if simulate_alerts_to_console:
            print(f'ALERT: {msg}')
        alerts += 1

    # Modified files
    for rel in sorted(set(current.keys()) & set(baseline.keys())):
        if current[rel] == baseline[rel]:
            logger.info(f'File "{rel}" verified OK.')
            ok += 1
        else:
            logger.warning(f'File "{rel}" integrity failed!')
            changed += 1

    return ok, changed, alerts


def update_baseline_to_current(directory: Path, logger: logging.Logger) -> None:
    current = build_current_index(directory)
    save_baseline(current)
    logger.info(f'Baseline updated to current state with {len(current)} file(s).')


# ---- Summary utilities ----

def parse_log_line(line: str) -> Tuple[datetime, str, str]:
    # Format: [YYYY-MM-DD HH:MM:SS] LEVEL: message
    try:
        ts_str, rest = line.split('] ', 1)
        ts = datetime.strptime(ts_str.strip('[]'), '%Y-%m-%d %H:%M:%S')
        level, msg = rest.split(': ', 1)
        return ts, level.strip(), msg.strip()
    except Exception:
        raise ValueError('Invalid log line format')


def read_summary(log_path: Path = LOG_FILE) -> Tuple[int, int, datetime | None, List[Tuple[datetime, str, str]]]:
    safe = corrupted = 0
    last_anomaly: datetime | None = None
    recent: List[Tuple[datetime, str, str]] = []
    if not log_path.exists():
        return safe, corrupted, last_anomaly, recent
    lines: List[str] = []
    with log_path.open('r', encoding='utf-8') as f:
        lines = f.readlines()
    # Keep last 200 lines for recent
    tail = lines[-200:]
    for line in tail:
        line = line.strip()
        if not line:
            continue
        try:
            ts, level, msg = parse_log_line(line)
        except ValueError:
            continue
        recent.append((ts, level, msg))
        if level == 'INFO' and 'verified OK' in msg:
            safe += 1
        if level in ('WARNING', 'ALERT'):
            # Anomaly
            if last_anomaly is None or ts > last_anomaly:
                last_anomaly = ts
        if level == 'WARNING' and 'integrity failed' in msg:
            corrupted += 1
    return safe, corrupted, last_anomaly, recent[-50:]  # return last 50 entries


# ---- Live state utilities (counts from filesystem, not logs) ----
def compute_current_counts(directory: Path) -> Tuple[int, int, int]:
    """
    Return (safe_count, corrupted_count, unknown_count) by comparing the current
    directory state to the baseline hashes.

    - safe: files present and matching baseline hash
    - corrupted: files present but hash != baseline hash
    - unknown: files present but not in baseline
    """
    baseline = load_baseline()
    current = build_current_index(directory)

    baseline_keys = set(baseline.keys())
    current_keys = set(current.keys())

    safe = 0
    corrupted = 0
    # unknown files are in current but not in baseline
    unknown = len(current_keys - baseline_keys)

    for rel in (current_keys & baseline_keys):
        if current[rel] == baseline[rel]:
            safe += 1
        else:
            corrupted += 1

    return safe, corrupted, unknown


# ---- CLI ----

def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Simple File Integrity and Suspicious Activity Monitor')
    parser.add_argument('command', choices=['init', 'scan', 'watch', 'update', 'summary'], help='Operation to perform')
    parser.add_argument('--dir', default=str(SECURE_DIR), help='Directory to monitor (default: ./secure_files)')
    parser.add_argument('--interval', type=float, default=5.0, help='Watch interval seconds (watch mode)')
    args = parser.parse_args(argv)

    directory = Path(args.dir).resolve()
    logger = setup_logger()

    if args.command == 'init':
        init_baseline(directory, logger)
        return 0

    if args.command == 'update':
        update_baseline_to_current(directory, logger)
        return 0

    if args.command == 'scan':
        ok, changed, alerts = scan_once(directory, logger)
        logger.info(f'Scan finished. OK={ok}, CHANGED={changed}, ALERTS={alerts}.')
        return 0

    if args.command == 'watch':
        logger.info(f'Starting watch on {directory} every {args.interval} seconds...')
        try:
            while True:
                ok, changed, alerts = scan_once(directory, logger)
                logger.info(f'Scan finished. OK={ok}, CHANGED={changed}, ALERTS={alerts}.')
                time.sleep(args.interval)
        except KeyboardInterrupt:
            logger.info('Watch stopped by user.')
            return 0

    if args.command == 'summary':
        safe, corrupted, last_anomaly, _ = read_summary(LOG_FILE)
        print('Ringkasan Monitoring:')
        print(f' - Jumlah file yang aman: {safe}')
        print(f' - Jumlah file rusak: {corrupted}')
        if last_anomaly:
            print(f' - Waktu terakhir ada anomali: {last_anomaly.strftime("%Y-%m-%d %H:%M:%S")}')
        else:
            print(' - Waktu terakhir ada anomali: (belum ada)')
        return 0

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
