import os
import time
import threading
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

API_KEY = os.environ.get("TWELVEDATA_API_KEY", "")
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
SYMBOL = "XAU/USD"

# เก็บรายการ Alert และราคาล่าสุดในหน่วยความจำ
alerts = []
last_price = None

def send_telegram(msg):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": msg}, timeout=10)
    except Exception as e:
        print("Telegram error:", e)

def check_alerts(price):
    global alerts
    for a in alerts:
        if a.get("triggered"):
            continue
        cond = a.get("cond")
        target = float(a.get("price", 0))
        hit = (cond == "above" and price >= target) or (cond == "below" and price <= target)
        if hit:
            a["triggered"] = True
            direction = "ทะลุขึ้น ≥" if cond == "above" else "หลุดลง ≤"
            send_telegram(f"🔔 XAU/USD Alert!\nราคา {direction} {target:.2f}\n(ราคาปัจจุบัน: {price:.2f})")

def poll_price_loop():
    global last_price
    while True:
        if API_KEY:
            try:
                url = f"https://api.twelvedata.com/price?symbol={SYMBOL}&apikey={API_KEY}"
                res = requests.get(url, timeout=10).json()
                if "price" in res:
                    price = float(res["price"])
                    last_price = price
                    check_alerts(price)
            except Exception as e:
                print("Price poll error:", e)
        # ดึงราคาทุก 3 นาที (180 วินาที) = 480 ครั้ง/วัน (ไม่เกินโควต้า 800)
        time.sleep(180)

@app.after_request
def add_cors(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response

@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "ok", "price": last_price, "alerts_count": len(alerts)})

@app.route("/alerts", methods=["POST", "OPTIONS"])
def sync_alerts():
    global alerts
    if request.method == "OPTIONS":
        return "", 200
    data = request.get_json(silent=True)
    if isinstance(data, list):
        alerts = data
        return jsonify({"status": "synced", "count": len(alerts)})
    return jsonify({"status": "error"}), 400

# รันลูปเช็กราคาใน Background Thread
threading.Thread(target=poll_price_loop, daemon=True).start()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
