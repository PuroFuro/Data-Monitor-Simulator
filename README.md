# File Integrity & Suspicious Activity Monitor (Python)

A simple file integrity checker and suspicious activity detector with logging and a tiny web dashboard (Flask).

| Nama | NRP    |
| :---   | :--- |
| Nathan Kho Pancras | 5027231002   |
| Rafael Jonathan Arnoldus | 5027231006   |
| Michael Kenneth Salim | 5027231008   |
| Rafael Ega Krisaditya | 5027231025   |
| Fico Simhanandi | 5027231030   |
| Elgracito Iryanda Endia | 5027231057   |

## Features

- Monitor a folder (`./secure_files/`) for:
  - File added (unknown file) → ALERT
  - File deleted/missing → ALERT
  - File modified (hash mismatch) → WARNING
  - File verified OK → INFO
- Baseline hash database saved in `hash_db.json` (SHA-256 per file).
- Logs to `security.log` in the format:

  ```
  [2025-10-30 13:25:11] INFO: File "config.json" verified OK.
  [2025-10-30 13:26:02] WARNING: File "data.txt" integrity failed!
  [2025-10-30 13:27:15] ALERT: Unknown file "hacked.js" detected.
  ```

- Summary reader to print:
  - Jumlah file yang aman
  - Jumlah file rusak
  - Jumlah file asing
  - Waktu terakhir ada anomali
- Bonus: Mini web UI (Flask) to display summary and recent logs.

## Setup (Windows PowerShell)

Optional but recommended: create a virtual environment.

```powershell
pip install -r requirements.txt
```

## Usage

Initialize baseline from current files in `secure_files/`:

```powershell
python .\monitor.py init
```

Scan once and log results:

```powershell
python .\monitor.py scan
```

Watch continuously (polling every 5 seconds by default):

```powershell
python .\monitor.py watch --interval 5
```

Show summary (reads `security.log`):

```powershell
python .\monitor.py summary
```

Update baseline to current state (after reviewing alerts):

```powershell
python .\monitor.py update
```

## Mini Web UI (Bonus)

Run the Flask app and open http://127.0.0.1:5000 in your browser:

```powershell
python .\app.py
```

It reads `security.log` and shows counts + the most recent 50 log entries.

## Notes

- All paths are relative to the project root. Modify with `--dir` if you need to monitor another folder.
- This uses simple polling (no external dependencies) for portability.
- The custom log level `ALERT` is defined between WARNING and ERROR.
- For grading/demo, use the sample files in `secure_files/` and try editing, deleting, or adding new files to see the alerts.
