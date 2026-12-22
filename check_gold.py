import os
import requests

# ==========================================
# ตั้งราคาเป้าหมายที่ต้องการให้แจ้งเตือนตรงนี้
# ==========================================
TARGET_ABOVE = 3600.00  # เตือนเมื่อราคาทะลุขึ้น >= 3600
TARGET_BELOW = 3550.00  # เตือนเมื่อราคาหลุดลง <= 3550
# ==========================================

API_KEY = os.environ["TWELVEDATA_API_KEY"]
TG_TOKEN = os.environ["TELEGRAM_TOKEN"]
TG_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

def send_telegram(message):
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    requests.post(url, json={"chat_id": TG_CHAT_ID, "text": message})

def check_price():
    url = f"https://api.twelvedata.com/price?symbol=XAU/USD&apikey={API_KEY}"
    res = requests.get(url, timeout=10).json()
    if "price" not in res:
        print("Error fetching price:", res)
        return

    price = float(res["price"])
    print(f"Current XAU/USD: {price}")

    if TARGET_ABOVE and price >= TARGET_ABOVE:
        send_telegram(f"🟢 XAU/USD Alert!\nราคาทองคำทะลุขึ้น ≥ {TARGET_ABOVE:.2f}\nราคาปัจจุบัน: {price:.2f}")
    elif TARGET_BELOW and price <= TARGET_BELOW:
        send_telegram(f"🔴 XAU/USD Alert!\nราคาทองคำหลุดลง ≤ {TARGET_BELOW:.2f}\nราคาปัจจุบัน: {price:.2f}")

if __name__ == "__main__":
    check_price()
