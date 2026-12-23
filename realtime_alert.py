import os
import json
import time
import base64
import threading
from datetime import datetime, timezone
import requests
import websocket
from flask import Flask, request, jsonify
from flask_cors import CORS
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)
CORS(app)

EXNESS_API_KEY = os.environ.get("EXNESS_API_KEY", "").strip()
EXNESS_API_SECRET = os.environ.get("EXNESS_API_SECRET", "").strip()
EXNESS_API_HOST = os.environ.get("EXNESS_API_HOST", "https://api.exness.com").rstrip("/")
EXNESS_ACCOUNT_ID = os.environ.get("EXNESS_ACCOUNT_ID", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

EMPTY_BODY_HASH = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
MAX_CANDLES = 1000

latest_tick = {"bid": None, "ask": None, "timestamp": 0, "price": None}
ws_status = {
    "state": "starting",
    "last_error": "",
    "access_point": "",
    "discovery_log": [],
}
cached_access_point = None
candle_store = {}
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

TF_TO_EXNESS = {
    "1min": "M1",
    "3min": "M3",
    "5min": "M5",
    "15min": "M15",
    "30min": "M30",
    "1h": "H1",
    "2h": "H2",
    "4h": "H4",
    "1day": "D1",
    "1week": "W1",
}

def b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def parse_ts_ms(ts_val) -> int:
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
    s = secret_str.strip()
    if "BEGIN PRIVATE KEY" in s:
        return serialization.load_pem_private_key(s.encode("utf-8"), password=None)
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
        if len(raw) in (32, 64):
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
    raise ValueError("Invalid EXNESS_API_SECRET")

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
            ap = r.json().get("access_point")
            if ap:
                ap_url = ap.rstrip("/") if ap.startswith("http") else f"https://{ap.rstrip('/')}"
                cached_access_point = ap_url
                ws_status["access_point"] = ap_url
                return ap_url
        elif r.status_code == 429:
            ws_status["last_error"] = f"discovery 429: {r.headers.get('Retry-After', '300')}s"
    except Exception as e:
        ws_status["discovery_log"].append(f"{path} -> ERR: {e}")
    return ""

def fetch_exness_history(tf: str, count: int = MAX_CANDLES) -> list:
    ap_url = discover_access_point()
    if not ap_url:
        return []
    exn_tf = TF_TO_EXNESS.get(tf, "M5")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for try_count in (count, 500, 300):
        path = (
            f"/v1/market-data/accounts/{EXNESS_ACCOUNT_ID}/candles"
            f"?instrument=XAUUSD&timeframe={exn_tf}&price_type=bid&from={now_iso}&count=-{try_count}"
        )
        try:
            headers = sign_headers("GET", path)
            r = requests.get(f"{ap_url}{path}", headers=headers, timeout=15)
            if r.status_code == 200:
                raw_candles = r.json().get("candles") or []
                parsed = []
                for c in raw_candles:
                    ts_val = c.get("time") or c.get("timestamp") or c.get("open_time")
                    o = c.get("open") or c.get("o")
                    h = c.get("high") or c.get("h")
                    l = c.get("low") or c.get("l")
                    cl = c.get("close") or c.get("c")
                    v = c.get("volume") or c.get("tick_volume") or c.get("v") or 0
                    if ts_val is not None and o is not None and cl is not None:
                        parsed.append({
                            "timestamp": parse_ts_ms(ts_val),
                            "open": float(o),
                            "high": float(h),
                            "low": float(l),
                            "close": float(cl),
                            "volume": float(v),
                        })
                parsed.sort(key=lambda x: x["timestamp"])
                return parsed
            print(f"History {tf} (count={try_count}) error {r.status_code}: {r.text[:200]}", flush=True)
            if r.status_code != 400:
                break
        except Exception as e:
            print(f"History {tf} exception: {e}", flush=True)
            break
    return []

def send_telegram(msg: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print(
            f"[TELEGRAM SKIP] token_set={bool(TELEGRAM_BOT_TOKEN)} chat_id_set={bool(TELEGRAM_CHAT_ID)}",
            flush=True,
        )
        return
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg},
            timeout=10,
        )
        print(f"[TELEGRAM] status={r.status_code} resp={r.text[:200]}", flush=True)
    except Exception as e:
        print(f"[TELEGRAM ERROR] {e}", flush=True)

def update_candles_and_alerts(bid: float, ask: float, ts_ms: int):
    latest_tick["bid"] = bid
    latest_tick["ask"] = ask
    latest_tick["price"] = bid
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
        elif not arr or bucket > arr[-1]["timestamp"]:
            arr.append({"timestamp": bucket, "open": bid, "high": bid, "low": bid, "close": bid, "volume": 1})
            if len(arr) > MAX_CANDLES:
                del arr[:-MAX_CANDLES]

    for a in alerts_list:
        if a.get("triggered"):
            continue
        cond = a.get("cond")
        target = float(a.get("price", 0))
        if (cond == "above" and bid >= target) or (cond == "below" and bid <= target):
            a["triggered"] = True
            txt = f"XAUUSD (Exness) Alert!\nราคา{'ทะลุขึ้น >=' if cond == 'above' else 'หลุดลง <='} {target:.2f}\nราคาล่าสุด (Bid): {bid:.2f}"
            print(f"[ALERT HIT] {cond} {target:.2f} (bid={bid:.2f})", flush=True)
            threading.Thread(target=send_telegram, args=(txt,), daemon=True).start()

def exness_ws_loop():
    backoff = 30
    while True:
        if not (EXNESS_API_KEY and EXNESS_API_SECRET and EXNESS_ACCOUNT_ID):
            ws_status["state"] = "missing_env"
            ws_status["last_error"] = "Missing EXNESS env vars"
            time.sleep(30)
            continue
        try:
            ws_status["state"] = "discovering_ap"
            ap_url = discover_access_point()
            if not ap_url:
                ws_status["state"] = "discovery_failed"
                wait_sec = 300 if "429" in ws_status.get("last_error", "") else backoff
                backoff = min(backoff * 2, 300)
                time.sleep(wait_sec)
                continue

            ws_status["access_point"] = ap_url
            ws_host = ap_url.replace("https://", "wss://").replace("http://", "ws://").rstrip("/")
            ws_path = f"/v1/server-events/accounts/{EXNESS_ACCOUNT_ID}/ws/ticks"
            ws_url = f"{ws_host}{ws_path}"
            headers = sign_headers("GET", ws_path)
            header_list = [f"{k}: {v}" for k, v in headers.items()]

            def on_open(ws):
                nonlocal backoff
                backoff = 30
                ws_status["state"] = "connected"
                ws_status["last_error"] = ""
                sub_msg = {
                    "id": "ticks-xauusd-1",
                    "subscribe": {
                        "event": "ticks",
                        "instruments": ["XAUUSD"],
                        "send-last-ticks-on-subscribe": True,
                    },
                }
                ws.send(json.dumps(sub_msg))

            def on_message(ws, message):
                try:
                    data = json.loads(message)
                    tick = data.get("tick") or data.get("data") or data
                    bid = tick.get("bid") or tick.get("b")
                    ask = tick.get("ask") or tick.get("a")
                    ts = tick.get("timestamp") or tick.get("ts")
                    if bid is not None:
                        bid_f = float(bid)
                        ask_f = float(ask) if ask is not None else bid_f
                        ts_i = parse_ts_ms(ts)
                        update_candles_and_alerts(bid_f, ask_f, ts_i)
                except Exception as e:
                    ws_status["last_error"] = f"parse: {e}"

            def on_error(ws, error):
                ws_status["state"] = "error"
                ws_status["last_error"] = str(error)

            def on_close(ws, code, msg):
                ws_status["state"] = "closed"
                if not ws_status["last_error"]:
                    ws_status["last_error"] = f"closed ({code}): {msg}"

            ws_status["state"] = "connecting_ws"
            ws_app = websocket.WebSocketApp(
                ws_url,
                header=header_list,
                on_open=on_open,
                on_message=on_message,
                on_error=on_error,
                on_close=on_close,
            )
            ws_app.run_forever(ping_interval=20, ping_timeout=10)
        except Exception as e:
            ws_status["state"] = "exception"
            ws_status["last_error"] = str(e)

        wait_sec = 300 if "429" in ws_status.get("last_error", "") else backoff
        backoff = min(backoff * 2, 300)
        ws_status["last_error"] = f"{ws_status.get('last_error', '')} | retry in {wait_sec}s"
        time.sleep(wait_sec)

print(
    f"[STARTUP] telegram_token_set={bool(TELEGRAM_BOT_TOKEN)} telegram_chat_id_set={bool(TELEGRAM_CHAT_ID)}",
    flush=True,
)
threading.Thread(target=exness_ws_loop, daemon=True).start()

@app.route("/")
def health():
    return jsonify({"status": "ok", "source": "exness", "latest_tick": latest_tick, "ws_status": ws_status})

@app.route("/price")
def get_price():
    return jsonify({**latest_tick, "ws_status": ws_status})

@app.route("/test-telegram")
def test_telegram():
    send_telegram("Test from Render server!")
    return jsonify({
        "ok": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID),
        "token_set": bool(TELEGRAM_BOT_TOKEN),
        "chat_id_set": bool(TELEGRAM_CHAT_ID),
    })

@app.route("/candles")
def get_candles():
    tf = request.args.get("tf", "5min")
    arr = candle_store.get(tf, [])
    if len(arr) < 50:
        hist = fetch_exness_history(tf, count=MAX_CANDLES)
        if hist:
            merged = {c["timestamp"]: c for c in hist}
            for live_c in arr:
                merged[live_c["timestamp"]] = live_c
            arr = sorted(merged.values(), key=lambda x: x["timestamp"])[-MAX_CANDLES:]
            candle_store[tf] = arr
    return jsonify({"tf": tf, "candles": arr})

@app.route("/alerts", methods=["GET", "POST"])
def manage_alerts():
    global alerts_list
    if request.method == "POST":
        data = request.get_json(silent=True)
        if isinstance(data, list):
            alerts_list = data
            active_cnt = sum(1 for a in alerts_list if not a.get("triggered"))
            print(f"[ALERTS SYNC] total={len(alerts_list)} active={active_cnt}", flush=True)
        return jsonify({"ok": True, "count": len(alerts_list)})
    return jsonify(alerts_list)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
