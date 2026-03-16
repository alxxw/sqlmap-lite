# sqlmap-lite

Single-file, MySQL-focused SQLi helper for simple authorized testing.

Checks included:
- Error-based hints
- Boolean-based response differences

Checks excluded:
- Time-based payloads

## Install

```bash
pip install .
```

## Usage

```bash
python sqlmap_lite.py --url "https://target/app.php?id=1" --authorized
```

Optional POST example:

```bash
python sqlmap_lite.py --url "https://target/login.php" --method POST --data "username=admin&password=test" --authorized
```

The script loads `.env` automatically and routes requests through `requests.Session` using `session.verify` with secure verification always enabled.
