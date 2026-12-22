import os
import json
import time
import threading
import requests
import websocket
from http.server import HTTPServer, BaseHTTPRequestHandler

SYMBOL = "XAU/USD"
API_KEY = os.environ["TWELVEDATA_API_KEY"]
TG_TOKEN = os.environ["TELEGRAM_TOKEN"]
TG_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

# เก็บรายการ Alert ที่ส่งมาจากเว็บแอป (รูปแบบ: [{"id": "...", "cond": "above", "price": 3600.0, "triggered": False}])
alerts = []
alerts_lock = threading.Lock()
last_price = None

def send_telegram(message):
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    try:
        requests.post(url, json={"chat_id": TG_CHAT_ID, "text": message}, timeout=10)
    except Exception as e:
        print("Telegram Error:", e)

def on_message(ws, message):
    global last_price
    data = json.loads(message)
    if data.get("event") == "price" and "price" in data:
        price = float(data["price"])
        last_price = price

        with alerts_lock:
            for a in alerts:
                if a.get("triggered"):
                    continue
                target = float(a["price"])
                cond = a["cond"]
                hit = (cond == "above" and price >= target) or (cond == "below" and price <= target)
                if hit:
                    a["triggered"] = True
                    arrow = "🟢 ทะลุขึ้น ≥" if cond == "above" else "🔴 หลุดลง ≤"
                    send_telegram(f"🔔 XAU/USD Real-time Alert!\nราคา{arrow} {target:.2f}\nราคาปัจจุบัน: {price:.2f}")

def on_open(ws):
    print("Connected to Twelve Data WebSocket!")
    ws.send(json.dumps({"action": "subscribe", "params": {"symbols": SYMBOL}}))

def on_error(ws, error):
    print("WS Error:", error)

def on_close(ws, close_status_code, close_msg):
    print("WS Closed, reconnecting in 5s...")

def run_ws():
    ws_url = f"wss://ws.twelvedata.com/v1/quotes/price?apikey={API_KEY}"
    while True:
        ws = websocket.WebSocketApp(
            ws_url,
            on_open=on_open,
            on_message=on_message,
            on_error=on_error,
            on_close=on_close
        )
        ws.run_forever()
        time.sleep(5)

class ApiHandler(BaseHTTPRequestHandler):
    def _send_cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self):
        self.send_response(200)
        self._send_cors()
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self._send_cors()
        self.end_headers()
        with alerts_lock:
            payload = {"status": "ok", "price": last_price, "alerts": alerts}
        self.wfile.write(json.dumps(payload).encode("utf-8"))

    def do_POST(self):
        if self.path == "/alerts":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            try:
                new_alerts = json.loads(body)
                if isinstance(new_alerts, list):
                    with alerts_lock:
                        alerts.clear()
                        for item in new_alerts:
                            alerts.append({
                                "id": str(item.get("id", "")),
                                "cond": item.get("cond", "above"),
                                "price": float(item.get("price", 0)),
                                "triggered": bool(item.get("triggered", False))
                            })
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self._send_cors()
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "count": len(alerts)}).encode("utf-8"))
                    return
            except Exception as e:
                print("POST Error:", e)

        self.send_response(400)
        self._send_cors()
        self.end_headers()
        self.wfile.write(b'{"ok": false}')

if __name__ == "__main__":
    threading.Thread(target=run_ws, daemon=True).start()
    port = int(os.environ.get("PORT", 10000))
    HTTPServer(("0.0.0.0", port), ApiHandler).serve_forever()
