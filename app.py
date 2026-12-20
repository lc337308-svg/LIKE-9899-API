from flask import Flask, request, jsonify
import asyncio
import threading
import time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import binascii
import aiohttp
import requests
import json
import like_pb2
import uid_generator_pb2
import visit_count_pb2
from google.protobuf.message import DecodeError
from collections import OrderedDict

app = Flask(__name__)

# ✅ Valid API keys
VALID_API_KEYS = {
    "LUCKYCC"
}

# ♾️ Unlimited likes tracking (stats only, no blocking limit)
UNLIMITED_LIKES = True
used_count = 0

# 🔄 JWT Auto-Refresh Config
JWT_API_URL = "https://jwt-api-fu2r.onrender.com/token"
REFRESH_INTERVAL_SECONDS = 6 * 60 * 60  # 6 hours
REGION_TOKEN_FILES = {
    "IND": "token_ind.json",
    "BR": "token_br.json",
    "BD": "token_bd.json",
}
jwt_refresh_lock = threading.Lock()
last_jwt_refresh = None
last_jwt_error = None


def _normalize_token_entries(payload):
    """Normalize various API response shapes into [{'token': '...'}, ...]."""
    raw_items = []
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        for key in ("tokens", "data", "jwt_tokens", "results"):
            if isinstance(payload.get(key), list):
                raw_items = payload[key]
                break
        if not raw_items:
            for key in ("token", "jwt", "access_token"):
                if isinstance(payload.get(key), str) and payload[key].strip():
                    raw_items = [payload[key].strip()]
                    break

    normalized = []
    for item in raw_items:
        if isinstance(item, str) and item.strip():
            normalized.append({"token": item.strip()})
        elif isinstance(item, dict):
            tok = item.get("token") or item.get("jwt") or item.get("access_token")
            if isinstance(tok, str) and tok.strip():
                entry = dict(item)
                entry["token"] = tok.strip()
                normalized.append(entry)
    return normalized


def fetch_and_update_jwt_tokens():
    """Fetch JWT tokens from API and update region token JSON files."""
    global last_jwt_refresh, last_jwt_error
    with jwt_refresh_lock:
        try:
            # Try region-specific query first; fallback to generic response
            updated_any = False
            for region, filename in REGION_TOKEN_FILES.items():
                resp = requests.get(
                    JWT_API_URL,
                    params={"region": region},
                    timeout=30,
                )
                resp.raise_for_status()
                data = resp.json()

                if isinstance(data, dict) and any(k in data for k in ("IND", "BR", "BD")):
                    region_entries = _normalize_token_entries(data.get(region))
                else:
                    region_entries = _normalize_token_entries(data)

                if region_entries:
                    with open(filename, "w") as f:
                        json.dump(region_entries, f, indent=2)
                    updated_any = True
                    app.logger.info(f"Updated {filename} with {len(region_entries)} JWT tokens.")

            if not updated_any:
                raise ValueError("JWT API returned no recognizable tokens.")

            last_jwt_refresh = int(time.time())
            last_jwt_error = None
        except Exception as e:
            last_jwt_error = str(e)
            app.logger.error(f"Auto JWT refresh failed: {e}")


def jwt_auto_refresh_loop():
    """Run JWT refresh on startup (after short delay) and every 6 hours."""
    time.sleep(3)
    fetch_and_update_jwt_tokens()
    while True:
        time.sleep(REFRESH_INTERVAL_SECONDS)
        fetch_and_update_jwt_tokens()


def start_jwt_scheduler():
    if getattr(start_jwt_scheduler, "_started", False):
        return
    start_jwt_scheduler._started = True
    t = threading.Thread(target=jwt_auto_refresh_loop, daemon=True, name="jwt-auto-refresh")
    t.start()


@app.route('/', methods=['GET'])
def home():
    return jsonify({
        "status": "online",
        "message": "LIKE API is running",
        "limit": "unlimited",
        "last_jwt_refresh": last_jwt_refresh,
        "last_jwt_error": last_jwt_error,
        "endpoints": {
            "/like": "Send likes (required: key, uid, region)",
            "/remain": "Check limit status (unlimited)",
            "/refresh-tokens": "Manually trigger JWT refresh (required: key)"
        },
        "example": "/like?key=LUCKYCC&uid=YOUR_UID&region=IND"
    })


def load_tokens(region):
    try:
        if region == "IND":
            path = "token_ind.json"
        elif region in {"BR", "US", "SAC", "NA"}:
            path = "token_br.json"
        else:
            path = "token_bd.json"

        with open(path, "r") as f:
            tokens = json.load(f)

        normalized = _normalize_token_entries(tokens)
        return normalized if normalized else None
    except Exception as e:
        app.logger.error(f"Error loading tokens for region {region}: {e}")
        return None


def encrypt_message(plaintext):
    try:
        key = b'4>!?DMF*4U+:T$.4'
        iv = b'tru1*eN!tIC.b}j~'
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_message = pad(plaintext, AES.block_size)
        encrypted_message = cipher.encrypt(padded_message)
        return binascii.hexlify(encrypted_message).decode('utf-8')
    except Exception as e:
        app.logger.error(f"Error encrypting message: {e}")
        return None


def create_protobuf_message(user_id, region):
    try:
        message = like_pb2.like()
        message.uid = int(user_id)
        message.region = region
        return message.SerializeToString()
    except Exception as e:
        app.logger.error(f"Error creating protobuf message: {e}")
        return None


async def send_request(encrypted_uid, token, url):
    try:
        edata = bytes.fromhex(encrypted_uid)
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB56"
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(url, data=edata, headers=headers) as response:
                return await response.text()
    except Exception as e:
        app.logger.error(f"Exception in send_request: {e}")
        return None


async def send_multiple_requests(uid, region, url):
    try:
        protobuf_message = create_protobuf_message(uid, region)
        if protobuf_message is None:
            return None
        encrypted_uid = encrypt_message(protobuf_message)
        if encrypted_uid is None:
            return None
        tokens = load_tokens(region)
        if tokens is None:
            return None
        tasks = []
        for i in range(100):
            token = tokens[i % len(tokens)]["token"]
            tasks.append(send_request(encrypted_uid, token, url))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return results
    except Exception as e:
        app.logger.error(f"Exception in send_multiple_requests: {e}")
        return None


def create_protobuf(uid):
    try:
        message = uid_generator_pb2.uid_generator()
        message.saturn_ = int(uid)
        message.garena = 1
        return message.SerializeToString()
    except Exception as e:
        app.logger.error(f"Error creating uid protobuf: {e}")
        return None


def enc(uid):
    protobuf_data = create_protobuf(uid)
    if protobuf_data is None:
        return None
    return encrypt_message(protobuf_data)


def make_request(encrypt, region, token):
    try:
        if region == "IND":
            url = "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"
        elif region in {"BR", "US", "SAC", "NA"}:
            url = "https://client.us.freefiremobile.com/GetPlayerPersonalShow"
        else:
            url = "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow"
        edata = bytes.fromhex(encrypt)
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB56"
        }
        response = requests.post(url, data=edata, headers=headers, verify=False)
        binary = response.content
        decoded = visit_count_pb2.Info()
        decoded.ParseFromString(binary)
        return decoded
    except DecodeError as e:
        app.logger.error(f"DecodeError: {e}")
        return None
    except Exception as e:
        app.logger.error(f"Error in make_request: {e}")
        return None


@app.route('/like', methods=['GET'])
def handle_requests():
    global used_count

    api_key = request.args.get("key")
    if api_key not in VALID_API_KEYS:
        result = OrderedDict([
            ("error", "Invalid or missing API key"),
            ("status", 3)
        ])
        return app.response_class(
            response=json.dumps(result, separators=(',', ':')),
            status=401,
            mimetype='application/json'
        )

    uid = request.args.get("uid")
    region = request.args.get("region", "").upper()
    if not uid or not region:
        return {"error": "UID and region are required"}, 400

    try:
        tokens = load_tokens(region)
        if not tokens:
            raise Exception("Failed to load tokens.")
        token = tokens[0]['token']
        encrypted_uid = enc(uid)
        if encrypted_uid is None:
            raise Exception("Encryption of UID failed.")
        before = make_request(encrypted_uid, region, token)
        if before is None:
            raise Exception("Failed to get initial info.")
        before_like = before.AccountInfo.Likes

        if region == "IND":
            url = "https://client.ind.freefiremobile.com/LikeProfile"
        elif region in {"BR", "US", "SAC", "NA"}:
            url = "https://client.us.freefiremobile.com/LikeProfile"
        else:
            url = "https://clientbp.ggpolarbear.com/LikeProfile"

        asyncio.run(send_multiple_requests(uid, region, url))

        after = make_request(encrypted_uid, region, token)
        if after is None:
            raise Exception("Failed to get final info.")
        after_like = after.AccountInfo.Likes
        like_given = after_like - before_like
        status = 1 if like_given > 0 else 2

        if status == 1:
            used_count += 1

        result = OrderedDict([
            ("LikesGivenByAPI", like_given),
            ("LikesafterCommand", after_like),
            ("LikesbeforeCommand", before_like),
            ("PlayerNickname", after.AccountInfo.PlayerNickname),
            ("Level", after.AccountInfo.Levels),
            ("Region", after.AccountInfo.PlayerRegion),
            ("UID", after.AccountInfo.UID),
            ("status", status),
            ("daily_limit", "unlimited"),
            ("used", used_count),
            ("remaining", "unlimited")
        ])

        return app.response_class(
            response=json.dumps(result, separators=(',', ':')),
            status=200,
            mimetype='application/json'
        )

    except Exception as e:
        app.logger.error(f"Error: {e}")
        return {"error": str(e)}, 500


@app.route('/remain', methods=['GET'])
def remain_info():
    data = {
        "daily_limit": "unlimited",
        "remaining": "unlimited",
        "used": used_count,
        "reset_info": "No limit"
    }
    return jsonify(data)


@app.route('/refresh-tokens', methods=['GET'])
def manual_refresh_tokens():
    api_key = request.args.get("key")
    if api_key not in VALID_API_KEYS:
        return jsonify({"error": "Invalid or missing API key", "status": 3}), 401

    fetch_and_update_jwt_tokens()
    return jsonify({
        "status": "ok" if last_jwt_error is None else "error",
        "last_jwt_refresh": last_jwt_refresh,
        "last_jwt_error": last_jwt_error
    })


start_jwt_scheduler()

if __name__ == '__main__':
    app.run(debug=True, use_reloader=False)
