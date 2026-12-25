import os
import json
import time
import base64
import threading
from datetime import datetime, timezone, timedelta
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
MAX_WATCHLIST = 5

# ค่าเริ่มต้นของ Watchlist (สูงสุด 5 สินทรัพย์)
watchlist_symbols = ["XAUUSD"]
active_ws_ref = None
ws_lock = threading.Lock()

# เก็บข้อมูลแยกตาม Symbol
latest_ticks = {}           # { "XAUUSD": {"bid": ..., "ask": ..., "timestamp": ..., "price": ...} }
candle_store = {}           # { "XAUUSD": { "5min": [...] } }
alerts_map = {}             # { "XAUUSD": [ ... ] }
indicator_alerts_map = {}   # { "XAUUSD": { "5min": {...} } }
last_ind_alert_bar_ts = {}  # { "XAUUSD_5min_sto": ts }

ws_status = {
    "state": "starting",
    "last_error": "",
    "access_point": "",
    "discovery_log": [],
}
cached_access_point = None
_instruments_cache = {"data": [], "ts": 0}
_news_cache = {"data": [], "ts": 0}
_news_debug = {"logs": []}
_sent_news_alerts = set()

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

def fetch_exness_instruments() -> list:
    now = time.time()
    if _instruments_cache["data"] and (now - _instruments_cache["ts"] < 3600):
        return _instruments_cache["data"]

    ap_url = discover_access_point()
    if ap_url:
        for path in (
            f"/v1/market-data/accounts/{EXNESS_ACCOUNT_ID}/instruments",
            f"/v1/trading/accounts/{EXNESS_ACCOUNT_ID}/instruments",
        ):
            try:
                headers = sign_headers("GET", path)
                r = requests.get(f"{ap_url}{path}", headers=headers, timeout=15)
                if r.status_code == 200:
                    j = r.json()
                    items = j.get("instruments") or j.get("data") or (j if isinstance(j, list) else [])
                    out = []
                    for it in items:
                        if isinstance(it, str):
                            out.append({"symbol": it.upper(), "digits": guess_digits(it.upper())})
                        elif isinstance(it, dict):
                            sym = (it.get("symbol") or it.get("instrument") or it.get("name") or "").upper()
                            if sym:
                                digs = it.get("digits") or it.get("precision") or guess_digits(sym)
                                out.append({"symbol": sym, "digits": int(digs)})
                    if out:
                        out.sort(key=lambda x: x["symbol"])
                        _instruments_cache["data"] = out
                        _instruments_cache["ts"] = now
                        return out
            except Exception as e:
                print(f"[INSTRUMENTS ERR] {path}: {e}", flush=True)

    fallback = [
        "XAUUSD", "BTCUSD", "ETHUSD", "EURUSD", "GBPUSD", "USDJPY",
        "AUDUSD", "USDCAD", "USDCHF", "NZDUSD", "EURJPY", "GBPJPY",
        "XAGUSD", "US30", "USTEC", "US500", "USOIL", "UKOIL"
    ]
    return [{"symbol": s, "digits": guess_digits(s)} for s in fallback]

def guess_digits(symbol: str) -> int:
    s = symbol.upper()
    if "JPY" in s:
        return 3
    if any(k in s for k in ("XAU", "XAG", "BTC", "ETH", "US30", "USTEC", "US500", "OIL")):
        return 2
    return 5

def fetch_exness_history(symbol: str, tf: str, count: int = MAX_CANDLES) -> list:
    ap_url = discover_access_point()
    if not ap_url:
        return []
    exn_tf = TF_TO_EXNESS.get(tf, "M5")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for try_count in (count, 500, 300):
        path = (
            f"/v1/market-data/accounts/{EXNESS_ACCOUNT_ID}/candles"
            f"?instrument={symbol}&timeframe={exn_tf}&price_type=bid&from={now_iso}&count=-{try_count}"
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
            print(f"History {symbol} {tf} (count={try_count}) error {r.status_code}: {r.text[:200]}", flush=True)
            if r.status_code != 400:
                break
        except Exception as e:
            print(f"History {symbol} {tf} exception: {e}", flush=True)
            break
    return []

def send_telegram(msg: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg},
            timeout=10,
        )
        print(f"[TELEGRAM] status={r.status_code}", flush=True)
    except Exception as e:
        print(f"[TELEGRAM ERROR] {e}", flush=True)

def format_tf_msg(cfg: dict, msg_key: str, default_msg: str, symbol: str, tf_label: str, val: float, price: float) -> str:
    tpl = str(cfg.get(msg_key, "")).strip()
    if not tpl:
        return default_msg
    digits = guess_digits(symbol)
    return (
        tpl.replace("{symbol}", symbol)
        .replace("{tf}", tf_label)
        .replace("{val}", f"{val:.2f}")
        .replace("{price}", f"{price:.{digits}f}")
    )

def calc_stochastic_last(candles: list, k_len: int = 9, k_smooth: int = 3, d_smooth: int = 3):
    n = len(candles)
    if n < k_len + k_smooth + d_smooth:
        return None, None
    raw_k = []
    for i in range(n):
        if i < k_len - 1:
            raw_k.append(None)
            continue
        window = candles[i - k_len + 1 : i + 1]
        lo = min(c["low"] for c in window)
        hi = max(c["high"] for c in window)
        raw_k.append(50.0 if hi == lo else ((candles[i]["close"] - lo) / (hi - lo)) * 100.0)

    def sma(arr, p):
        out = []
        for i in range(len(arr)):
            if i < p - 1:
                out.append(None)
                continue
            vals = [x for x in arr[i - p + 1 : i + 1] if x is not None]
            out.append(sum(vals) / p if len(vals) == p else None)
        return out

    sk = sma(raw_k, k_smooth)
    sd = sma(sk, d_smooth)
    return sk[-1], sd[-1]

def calc_rsi_last(candles: list, period: int = 14):
    n = len(candles)
    if n <= period:
        return None
    sum_gain = 0.0
    sum_loss = 0.0
    rsi_val = None
    for i in range(1, n):
        diff = candles[i]["close"] - candles[i - 1]["close"]
        gain = diff if diff > 0 else 0.0
        loss = -diff if diff < 0 else 0.0
        if i <= period:
            sum_gain += gain
            sum_loss += loss
            if i == period:
                avg_g = sum_gain / period
                avg_l = sum_loss / period
                rs = 100.0 if avg_l == 0 else avg_g / avg_l
                rsi_val = 100.0 - (100.0 / (1.0 + rs))
        else:
            sum_gain = ((sum_gain * (period - 1)) + gain) / period
            sum_loss = ((sum_loss * (period - 1)) + loss) / period
            rs = 100.0 if sum_loss == 0 else sum_gain / sum_loss
            rsi_val = 100.0 - (100.0 / (1.0 + rs))
    return rsi_val

def check_closed_candle_indicator_alerts(symbol: str, tf: str, closed_candles: list):
    cfg = indicator_alerts_map.get(symbol, {}).get(tf)
    if not cfg or not isinstance(cfg, dict) or (not cfg.get("sto") and not cfg.get("rsi")):
        return
    if len(closed_candles) < 30:
        hist = fetch_exness_history(symbol, tf, count=200)
        if hist:
            merged = {c["timestamp"]: c for c in hist}
            for c in closed_candles:
                merged[c["timestamp"]] = c
            closed_candles = sorted(merged.values(), key=lambda x: x["timestamp"])
    if len(closed_candles) < 20:
        return

    closed_ts = closed_candles[-1]["timestamp"]
    tf_label = TF_TO_EXNESS.get(tf, tf)
    close_price = closed_candles[-1]["close"]
    digits = guess_digits(symbol)

    if cfg.get("sto"):
        key = f"{symbol}_{tf}_sto"
        if last_ind_alert_bar_ts.get(key) != closed_ts:
            k_val, _ = calc_stochastic_last(closed_candles, 9, 3, 3)
            if k_val is not None:
                if k_val >= 80:
                    last_ind_alert_bar_ts[key] = closed_ts
                    default_msg = f"🔴 {symbol} [{tf_label}] STO OB\nStoch: {k_val:.2f} | ปิด: {close_price:.{digits}f}"
                    msg = format_tf_msg(cfg, "sto_ob", default_msg, symbol, tf_label, k_val, close_price)
                    threading.Thread(target=send_telegram, args=(msg,), daemon=True).start()
                elif k_val <= 20:
                    last_ind_alert_bar_ts[key] = closed_ts
                    default_msg = f"🟢 {symbol} [{tf_label}] STO OS\nStoch: {k_val:.2f} | ปิด: {close_price:.{digits}f}"
                    msg = format_tf_msg(cfg, "sto_os", default_msg, symbol, tf_label, k_val, close_price)
                    threading.Thread(target=send_telegram, args=(msg,), daemon=True).start()

    if cfg.get("rsi"):
        key = f"{symbol}_{tf}_rsi"
        if last_ind_alert_bar_ts.get(key) != closed_ts:
            rsi_val = calc_rsi_last(closed_candles, 14)
            if rsi_val is not None:
                if rsi_val >= 70:
                    last_ind_alert_bar_ts[key] = closed_ts
                    default_msg = f"🔴 {symbol} [{tf_label}] RSI OB\nRSI: {rsi_val:.2f} | ปิด: {close_price:.{digits}f}"
                    msg = format_tf_msg(cfg, "rsi_ob", default_msg, symbol, tf_label, rsi_val, close_price)
                    threading.Thread(target=send_telegram, args=(msg,), daemon=True).start()
                elif rsi_val <= 30:
                    last_ind_alert_bar_ts[key] = closed_ts
                    default_msg = f"🟢 {symbol} [{tf_label}] RSI OS\nRSI: {rsi_val:.2f} | ปิด: {close_price:.{digits}f}"
                    msg = format_tf_msg(cfg, "rsi_os", default_msg, symbol, tf_label, rsi_val, close_price)
                    threading.Thread(target=send_telegram, args=(msg,), daemon=True).start()

def update_candles_and_alerts(symbol: str, bid: float, ask: float, ts_ms: int):
    sym = symbol.upper()
    prev_tick = latest_ticks.get(sym)
    prev_bid = prev_tick.get("bid") if prev_tick else None
    latest_ticks[sym] = {"bid": bid, "ask": ask, "price": bid, "timestamp": ts_ms}

    sym_candles = candle_store.setdefault(sym, {})
    for tf, step in TF_MS.items():
        bucket = (ts_ms // step) * step
        arr = sym_candles.setdefault(tf, [])
        if arr and arr[-1]["timestamp"] == bucket:
            b = arr[-1]
            b["high"] = max(b["high"], bid)
            b["low"] = min(b["low"], bid)
            b["close"] = bid
            b["volume"] += 1
        elif not arr or bucket > arr[-1]["timestamp"]:
            had_prev_bar = len(arr) > 0
            arr.append({"timestamp": bucket, "open": bid, "high": bid, "low": bid, "close": bid, "volume": 1})
            if len(arr) > MAX_CANDLES:
                del arr[:-MAX_CANDLES]
            if had_prev_bar:
                closed_snapshot = list(arr[:-1])
                threading.Thread(
                    target=check_closed_candle_indicator_alerts,
                    args=(sym, tf, closed_snapshot),
                    daemon=True,
                ).start()

    digits = guess_digits(sym)
    for a in alerts_map.get(sym, []):
        if a.get("triggered"):
            continue
        target = float(a.get("price", 0))
        if prev_bid is None:
            hit = abs(bid - target) <= (10 ** -digits)
        else:
            hit = (prev_bid < target <= bid) or (prev_bid > target >= bid) or (bid == target)

        if hit:
            a["triggered"] = True
            custom_msg = str(a.get("message", "")).strip()
            txt = custom_msg if custom_msg else f"🔔 {sym} Alert!\nราคาวิ่งผ่าน {target:.{digits}f}\nล่าสุด: {bid:.{digits}f}"
            threading.Thread(target=send_telegram, args=(txt,), daemon=True).start()

def send_ws_subscribe(ws):
    if not ws:
        return
    try:
        sub_msg = {
            "id": f"ticks-{int(time.time())}",
            "subscribe": {
                "event": "ticks",
                "instruments": watchlist_symbols[:MAX_WATCHLIST],
                "send-last-ticks-on-subscribe": True,
            },
        }
        ws.send(json.dumps(sub_msg))
        print(f"[WS SUB] {watchlist_symbols[:MAX_WATCHLIST]}", flush=True)
    except Exception as e:
        print(f"[WS SUB ERR] {e}", flush=True)

def exness_ws_loop():
    global active_ws_ref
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
                with ws_lock:
                    global active_ws_ref
                    active_ws_ref = ws
                ws_status["state"] = "connected"
                ws_status["last_error"] = ""
                send_ws_subscribe(ws)

            def on_message(ws, message):
                try:
                    data = json.loads(message)
                    tick = data.get("tick") or data.get("data") or data
                    sym = (tick.get("instrument") or tick.get("symbol") or "XAUUSD").upper()
                    bid = tick.get("bid") or tick.get("b")
                    ask = tick.get("ask") or tick.get("a")
                    ts = tick.get("timestamp") or tick.get("ts")
                    if bid is not None:
                        bid_f = float(bid)
                        ask_f = float(ask) if ask is not None else bid_f
                        ts_i = parse_ts_ms(ts)
                        update_candles_and_alerts(sym, bid_f, ask_f, ts_i)
                except Exception as e:
                    ws_status["last_error"] = f"parse: {e}"

            def on_error(ws, error):
                ws_status["state"] = "error"
                ws_status["last_error"] = str(error)

            def on_close(ws, code, msg):
                with ws_lock:
                    global active_ws_ref
                    if active_ws_ref is ws:
                        active_ws_ref = None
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

def fetch_ff_usd_red_news(target_currency="USD"):
    now_utc = datetime.now(timezone.utc)
    urls = [
        "https://nfs.faireconomy.media/ff_calendar_thisweek.json",
        "https://nfs.faireconomy.media/ff_calendar_nextweek.json",
    ]
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.forexfactory.com/",
    }
    collected = []
    seen_times = set()
    logs = []

    for url in urls:
        try:
            r = requests.get(url, headers=headers, timeout=15)
            logs.append(f"{url.split('/')[-1]} -> status={r.status_code}")
            if r.status_code != 200:
                continue
            events = r.json() or []
            logs.append(f"{url.split('/')[-1]} -> events={len(events)}")
            for ev in events:
                country = (ev.get("country") or "").strip().upper()
                impact = (ev.get("impact") or "").strip()
                title = (ev.get("title") or "High Impact News").strip()
                date_str = ev.get("date")
                if country != target_currency.upper() or impact != "High" or not date_str:
                    continue
                try:
                    dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    dt_utc = dt.astimezone(timezone.utc)
                    if dt_utc > now_utc:
                        time_key = dt_utc.strftime("%Y-%m-%dT%H:%M")
                        if time_key in seen_times:
                            continue
                        seen_times.add(time_key)
                        collected.append({
                            "title": title,
                            "country": country,
                            "date": dt_utc.isoformat(),
                            "_ts": dt_utc.timestamp(),
                        })
                except Exception as e:
                    logs.append(f"parse_err: {e}")
        except Exception as e:
            logs.append(f"{url.split('/')[-1]} -> ERR: {e}")

    _news_debug["logs"] = logs
    collected.sort(key=lambda item: item["_ts"])
    return [{"title": x["title"], "country": x["country"], "date": x["date"]} for x in collected[:2]]

def news_alert_loop():
    while True:
        try:
            now_ts = time.time()
            if now_ts - _news_cache["ts"] > 900 or not _news_cache["data"]:
                _news_cache["data"] = fetch_ff_usd_red_news("USD")
                _news_cache["ts"] = now_ts

            now_utc = datetime.now(timezone.utc)
            for item in _news_cache.get("data", []):
                dt_str = item.get("date")
                title = item.get("title", "USD High Impact News")
                country = item.get("country", "USD")
                if not dt_str:
                    continue
                key = f"{country}_{title}_{dt_str}"
                if key in _sent_news_alerts:
                    continue
                dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                diff_sec = (dt.astimezone(timezone.utc) - now_utc).total_seconds()
                if 0 < diff_sec <= 900:
                    _sent_news_alerts.add(key)
                    mins_left = max(1, int(round(diff_sec / 60)))
                    dt_th = dt.astimezone(timezone(timedelta(hours=7))).strftime("%d/%m %H:%M")
                    msg = f"🟢 แจ้งเตือนข่าวกล่องแดง ({country})!\nข่าว: {title}\nเวลาออก: {dt_th} (อีก ~{mins_left} นาที)"
                    send_telegram(msg)
        except Exception as e:
            print(f"[NEWS LOOP ERR] {e}", flush=True)
        time.sleep(30)

threading.Thread(target=exness_ws_loop, daemon=True).start()
threading.Thread(target=news_alert_loop, daemon=True).start()

@app.route("/")
def health():
    return jsonify({
        "status": "ok",
        "source": "exness",
        "watchlist": watchlist_symbols,
        "latest_ticks": latest_ticks,
        "ws_status": ws_status
    })

@app.route("/instruments")
def get_instruments():
    q = request.args.get("q", "").strip().upper()
    items = fetch_exness_instruments()
    if q:
        items = [x for x in items if q in x["symbol"]]
    return jsonify({"instruments": items[:50]})

@app.route("/watchlist", methods=["GET", "POST"])
def manage_watchlist():
    global watchlist_symbols
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        syms = data.get("symbols") or []
        clean = []
        for s in syms:
            su = str(s).strip().upper()
            if su and su not in clean:
                clean.append(su)
        watchlist_symbols = clean[:MAX_WATCHLIST] if clean else ["XAUUSD"]

        # เคลียร์ RAM ของคู่เงินที่ถูกเอาออกจาก Watchlist
        for old_sym in list(candle_store.keys()):
            if old_sym not in watchlist_symbols:
                candle_store.pop(old_sym, None)
                latest_ticks.pop(old_sym, None)

        with ws_lock:
            ws = active_ws_ref
        if ws:
            threading.Thread(target=send_ws_subscribe, args=(ws,), daemon=True).start()

        return jsonify({"ok": True, "watchlist": watchlist_symbols})
    return jsonify({"watchlist": watchlist_symbols})

@app.route("/price")
def get_price():
    sym = request.args.get("symbol", "XAUUSD").strip().upper()
    tick = latest_ticks.get(sym, {"bid": None, "ask": None, "timestamp": 0, "price": None})
    return jsonify({**tick, "symbol": sym, "digits": guess_digits(sym), "ws_status": ws_status})

@app.route("/prices")
def get_prices():
    return jsonify({"ticks": latest_ticks, "ws_status": ws_status})

@app.route("/news")
def get_red_news():
    now = time.time()
    if request.args.get("refresh") == "1" or now - _news_cache["ts"] > 900 or not _news_cache["data"]:
        _news_cache["data"] = fetch_ff_usd_red_news("USD")
        _news_cache["ts"] = now
    return jsonify({"news": _news_cache["data"], "debug": _news_debug["logs"]})

@app.route("/test-telegram")
def test_telegram():
    send_telegram("Test from Render server!")
    return jsonify({"ok": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)})

@app.route("/candles")
def get_candles():
    sym = request.args.get("symbol", "XAUUSD").strip().upper()
    tf = request.args.get("tf", "5min")
    arr = candle_store.get(sym, {}).get(tf, [])
    if len(arr) < 50:
        hist = fetch_exness_history(sym, tf, count=MAX_CANDLES)
        if hist:
            merged = {c["timestamp"]: c for c in hist}
            for live_c in arr:
                merged[live_c["timestamp"]] = live_c
            arr = sorted(merged.values(), key=lambda x: x["timestamp"])[-MAX_CANDLES:]
            candle_store.setdefault(sym, {})[tf] = arr
    return jsonify({"symbol": sym, "tf": tf, "digits": guess_digits(sym), "candles": arr})

@app.route("/alerts", methods=["GET", "POST"])
def manage_alerts():
    sym = request.args.get("symbol", "XAUUSD").strip().upper()
    if request.method == "POST":
        data = request.get_json(silent=True)
        if isinstance(data, list):
            alerts_map[sym] = data
        return jsonify({"ok": True, "symbol": sym, "count": len(alerts_map.get(sym, []))})
    return jsonify(alerts_map.get(sym, []))

@app.route("/indicator-alerts", methods=["GET", "POST"])
def manage_indicator_alerts():
    sym = request.args.get("symbol", "XAUUSD").strip().upper()
    if request.method == "POST":
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            indicator_alerts_map[sym] = data
        return jsonify({"ok": True, "symbol": sym, "config": indicator_alerts_map.get(sym, {})})
    return jsonify(indicator_alerts_map.get(sym, {}))

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
