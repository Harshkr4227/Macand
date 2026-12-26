# Offline Transfer (Milestone 1)

## Setup (once, with internet)
    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt

## Run (offline)
1. Turn on the Moto hotspot (mobile data off) and connect the Mac.
2. `.venv/bin/python server.py` (allow incoming connections if macOS asks).
3. Scan the QR code with the phone.

- Phone to Mac: files land in `~/OfflineTransfer/Received`.
- Mac to phone: put files in `~/OfflineTransfer/Shared`, or add them in the Mac's browser.
- Options: `--host`, `--port`, `--dir`, `--ttl` (minutes).
- `/health` is open and returns only `{"status":"ok"}`. Every other route needs the token.

## Limits
- No resume or checksum yet (M3). No HTTP Range downloads yet (M2).
- Plain HTTP: the token and files are unencrypted, so use only a hotspot you trust.
- The token is reusable until it expires (not one-time).
