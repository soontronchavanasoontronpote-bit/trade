import os
import json
import time
import base64
import threading
from datetime import datetime
import requests
import websocket
from flask import Flask, request, jsonify
from flask_cors import CORS
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)
CORS(app)

# ดึงค่าจาก Environment Variables บน Render
EXNESS_API_KEY = os.environ.get("EXNESS_API_KEY", "").strip()
EXNESS_API_SECRET = os.environ.get("EXNESS_API_SECRET", "").strip()
EXNESS_API_HOST = os.environ.get("EXNESS_API_HOST", "https://api.exness.com").rstrip("/")
EXNESS_ACCOUNT_ID = os.environ.get("EXNESS_ACCOUNT_ID", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

EMPTY_BODY_HASH = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"

# สถานะราคาและแท่งเทียนสดใน Memory
latest_tick = {"bid": None, "ask": None, "timestamp": 0, "price": None}
ws_status = {
    "state": "starting",
    "last_error": "",
    "access_point": "",
    "discovery_log": [],
}
cached_access_point = None
candle_store = {}  # tf -> list of {timestamp, open, high, low, close, volume}
alerts_list = []

TF_MS = {
    "1min": 60000,
    "3min": 180000,
    "5min": 300000,
    "15min": 900000,
    "30min": 1800000,
    "1h": 3600000,
    "2h": 7200000,
    "4h": 14400000,
    "1day": 86400000,
    "1week": 604800000,
}

def b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def parse_ts_ms(ts_val) -> int:
    """แปลง timestamp ทั้งแบบ ISO string และแบบตัวเลข ให้เป็น milliseconds"""
    if ts_val is None:
        return int(time.time() * 1000)
    if isinstance(ts_val, (int, float)):
        return int(ts_val) if ts_val > 10**12 else int(ts_val * 1000)
    s = str(ts_val).strip()
    if s.isdigit():
        n = int(s)
        return n if n > 10**12 else n * 1000
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except Exception:
        return int(time.time() * 1000)

def load_private_key(secret_str: str) -> Ed25519PrivateKey:
    """รองรับทั้ง PEM, base64url raw 32 bytes, หรือ hex 32 bytes"""
    s = secret_str.strip()
    if "BEGIN PRIVATE KEY" in s:
        return serialization.load_pem_private_key(s.encode("utf-8"), password=None)
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
        if len(raw) == 32:
            return Ed25519PrivateKey.from_private_bytes(raw)
        if len(raw) == 64:
            return Ed25519PrivateKey.from_private_bytes(raw[:32])
        if b"BEGIN" in raw:
            return serialization.load_pem_private_key(raw, password=None)
    except Exception:
        pass
    try:
        raw = bytes.fromhex(s)
        if len(raw) in (32, 64):
            return Ed25519PrivateKey.from_private_bytes(raw[:32])
    except Exception:
        pass
    raise ValueError("ไม่สามารถแปลง EXNESS_API_SECRET เป็น Ed25519 Private Key ได้")

def sign_headers(method: str, path: str, idempotency_key: str = "", body_hash: str = EMPTY_BODY_HASH) -> dict:
    ts = int(time.time() * 1000)
    payload_obj = {
        "api_key": EXNESS_API_KEY,
        "idempotency_key": idempotency_key,
        "timestamp": ts,
        "sign_version": 1,
        "method": method.upper(),
        "path": path,
        "body_hash": body_hash,
    }
    payload_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    exn_data = b64url_nopad(payload_bytes)

    priv_key = load_private_key(EXNESS_API_SECRET)
    signature = priv_key.sign(payload_bytes)
    exn_sign = b64url_nopad(signature)

    return {
        "User-Agent": "MT5XAUUSDWeb/1.0",
        "EXN-API-KEY": EXNESS_API_KEY,
        "EXN-IDEMPOTENCY-KEY": idempotency_key,
        "EXN-TIMESTAMP": str(ts),
        "EXN-SIGN-VERSION": "1",
        "EXN-DATA": exn_data,
        "EXN-SIGN": exn_sign,
    }

def discover_access_point() -> str:
    """เรียก GET /v1/trading/access-point?account_id=... และ cache ค่าไว้"""
    global cached_access_point
    if cached_access_point:
        return cached_access_point

    ws_status["discovery_log"] = []
    if not EXNESS_API_KEY or not EXNESS_API_SECRET or not EXNESS_ACCOUNT_ID:
        return ""

    path = f"/v1/trading/access-point?account_id={EXNESS_ACCOUNT_ID}"
    try:
        headers = sign_headers("GET", path)
        r = requests.get(f"{EXNESS_API_HOST}{path}", headers=headers, timeout=15)
        entry = f"{path} -> {r.status_code}: {r.text[:300]}"
        ws_status["discovery_log"].append(entry)
        print("Discovery", entry, flush=True)

        if r.status_code == 200:
            j = r.json()
            ap = j.get("access_point")
            if ap:
                ap_url = ap.rstrip("/") if ap.startswith("http") else f"https://{ap.rstrip('/')}"
                cached_access_point = ap_url
                ws_status["access_point"] = ap_url
                return ap_url
        elif r.status_code == 429:
            ws_status["last_error"] = f"discovery 429: {r.headers.get('Retry-After', '300')}s"
    except Exception as e:
        entry = f"{path} -> ERR: {e}"
        ws_status["discovery_log"].append(entry)
        print("Access point discovery error:", entry, flush=True)

    return ""

def send_telegram(msg: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg},
            timeout=10,
        )
    except Exception as e:
        print("Telegram error:", e, flush=True)

def update_candles_and_alerts(bid: float, ask: float, ts_ms: int):
    latest_tick["bid"] = bid
    latest_tick["ask"] = ask
    latest_tick["price"] = bid  # กราฟ MT5/Exness ใช้ราคา Bid
    latest_tick["timestamp"] = ts_ms

    for tf, step in TF_MS.items():
        bucket = (ts_ms // step) * step
        arr = candle_store.setdefault(tf, [])
        if arr and arr[-1]["timestamp"] == bucket:
            b = arr[-1]
            b["high"] = max(b["high"], bid)
            b["low"] = min(b["low"], bid)
            b["close"] = bid
            b["volume"] += 1
        else:
            arr.append({
                "timestamp": bucket,
                "open": bid,
                "high": bid,
                "low": bid,
                "close": bid,
                "volume": 1,
            })
            if len(arr) > 500:
                del arr[:-500]

    for a in alerts_list:
        if a.get("triggered"):
            continue
        cond = a.get("cond")
        target = float(a.get("price", 0))
        if (cond == "above" and bid >= target) or (cond == "below" and bid <= target):
            a["triggered"] = True
            txt = f"🔔 XAUUSD (Exness) Alert!\nราคา{'ทะลุขึ้น ≥' if cond == 'above' else 'หลุดลง ≤'} {target:.2f}\nราคาล่าสุด (Bid): {bid:.2f}"
            send_telegram(txt)

def exness_ws
