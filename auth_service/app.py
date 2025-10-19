from flask import Flask, request, jsonify
from flask_jwt_extended import (
    create_access_token, JWTManager, jwt_required, 
    get_jwt, get_jwt_identity
)
import datetime

app = Flask(__name__)

# --- KONFIGURASI JWT ---
# Secret key harus sama di semua layanan yang ingin memverifikasi token ini.
app.config["JWT_SECRET_KEY"] = "super-secret-key-auth"
# Token akan kadaluarsa setelah 30 menit
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = datetime.timedelta(minutes=30)
jwt = JWTManager(app)

# Database token yang dibatalkan (Blacklist) - Simulasi Redis/Penyimpanan Terpusat
# Token yang JTI-nya ada di sini berarti telah dibatalkan (revoked)
BLACKLIST = set()

# Fungsi callback untuk internal check (hanya dipakai di sini)
def check_if_token_is_revoked(jwt_header, jwt_payload):
    jti = jwt_payload["jti"]
    return jti in BLACKLIST

# Konfigurasi JWT untuk menggunakan fungsi blacklisting ini
jwt.token_in_blocklist_loader(check_if_token_is_revoked)

# Database sederhana in-memory untuk pengguna
users = {
    "user1": "pass123",
    "admin": "admin456"
}

@app.route("/login", methods=["POST"])
def login():
    """Endpoint untuk login dan menghasilkan token JWT."""
    data = request.get_json()
    username = data.get("username", None)
    password = data.get("password", None)

    if username in users and users[username] == password:
        access_token = create_access_token(identity=username)
        return jsonify(access_token=access_token), 200
    else:
        return jsonify({"msg": "Username atau password salah"}), 401

@app.route("/logout", methods=["POST"])
@jwt_required()
def logout():
    """Endpoint untuk logout dengan membatalkan (blacklisting) token yang digunakan."""
    jti = get_jwt()["jti"]
    
    # Tambahkan JTI ke daftar blacklist (Simulasi penyimpanan terpusat)
    BLACKLIST.add(jti)
    
    return jsonify({"msg": "Logout berhasil. Token telah diblacklist."}), 200

@app.route("/check_revoked", methods=["POST"])
@jwt_required() # Memastikan token setidaknya valid secara format dan signature
def check_revoked():
    """ENDPOINT INTERNAL: Digunakan oleh layanan lain untuk memeriksa apakah token dibatalkan."""
    # Gunakan fungsi blacklisting yang sudah ada
    if check_if_token_is_revoked(None, get_jwt()):
        # Jika token ada di BLACKLIST
        return jsonify({"is_revoked": True}), 401
    
    # Jika token tidak dibatalkan
    return jsonify({"is_revoked": False, "identity": get_jwt_identity()}), 200

if __name__ == "__main__":
    print("Auth Service berjalan di port 5000...")
    app.run(port=5000, debug=True)
