# server/app.py
from flask import Flask, request, jsonify
import time, hmac, hashlib, json, os
import csv
from pathlib import Path

app = Flask(__name__)

# In real system this comes from ENV/DB
DEVICES = {
    "DEVICE_API_KEY_1": {
        "device_id": "MACHINE_01",
        "secret": os.environ.get("DEVICE_SECRET_1", "supersecret1").encode()
    }
}

MAX_SKEW = 120  # seconds

# CSV Storage Setup
DATA_FILE = Path("data.csv")

def append_to_csv(payload):
    file_exists = DATA_FILE.exists()
    with DATA_FILE.open("a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["device_id", "timestamp", "value"])
        if not file_exists:
            writer.writeheader()
        writer.writerow(payload)

def verify_request(api_key, signature, raw_body):
    if api_key not in DEVICES:
        return False, "Unknown API key"
    
    secret = DEVICES[api_key]["secret"]
    expected_sig = hmac.new(secret, raw_body.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(signature or "", expected_sig):
        return False, "Bad signature"

    try:
        payload = json.loads(raw_body)
        ts = int(payload["timestamp"])
    except Exception:
        return False, "Invalid timestamp/payload"

    if abs(time.time() - ts) > MAX_SKEW:
        return False, "Stale payload"

    return True, payload

@app.post("/upload")
def upload():
    api_key = request.headers.get("X-API-KEY")
    signature = request.headers.get("X-SIGNATURE")
    raw_body = request.get_data().decode()

    ok, result = verify_request(api_key, signature, raw_body)
    if not ok:
        return jsonify({"status": "error", "reason": result}), 400

    payload = result

    append_to_csv(payload)
    print("✅ Stored:", payload)

    return jsonify({"status": "ok"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
