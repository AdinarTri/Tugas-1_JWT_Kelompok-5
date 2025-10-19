from flask import Flask, jsonify, request
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity
import requests

app = Flask(__name__)

# --- KONFIGURASI JWT ---
app.config["JWT_SECRET_KEY"] = "super-secret-key-auth"
jwt = JWTManager(app)

AUTH_SERVICE_URL = "http://127.0.0.1:5000"

# Hapus callback revoked_token_loader yang tidak efektif di layanan satelit
# dan ganti dengan cek HTTP manual.

@app.route("/users", methods=["GET"])
@jwt_required()
def get_user_data():
    """
    Endpoint terlindungi untuk mengambil data pengguna.
    Token diverifikasi dan status 'revoked' diperiksa melalui Auth Service.
    """
    
    # 1. Ambil token (yang sudah divalidasi signaturnya oleh @jwt_required)
    # Ini diperlukan untuk diteruskan ke Auth Service
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    
    # 2. Panggil Auth Service untuk Cek Revoked Status (Blacklisting)
    headers = {"Authorization": f"Bearer {token}"}
    try:
        # Panggil endpoint validasi terpusat
        response = requests.post(f"{AUTH_SERVICE_URL}/check_revoked", headers=headers)
        
        # Periksa apakah Auth Service menolak token (Status 401 dan is_revoked: True)
        if response.status_code == 401 and response.json().get("is_revoked"):
             return jsonify({"msg": "Token telah dibatalkan (revoked) oleh Auth Service."}), 401
        
        # Periksa kegagalan lain (misalnya signature error, expired, atau Auth Service error)
        if response.status_code != 200:
            return jsonify({"msg": "Token tidak valid (signature, expired, atau error Auth Service)."}), 401
            
    except requests.exceptions.ConnectionError:
        return jsonify({"msg": "Gagal terhubung ke Auth Service (Token Validation Failed)."}), 503
    except Exception as e:
        return jsonify({"msg": f"Error validasi token: {e}"}), 500


    # 3. Jika lolos cek, lanjutkan
    current_user = get_jwt_identity()
    
    return jsonify({
        "msg": f"Selamat datang, {current_user}! Data pengguna rahasia berhasil diambil.",
        "user_details": {
            "username": current_user,
            "role": "standard" if current_user == 'user1' else "admin"
        }
    }), 200

if __name__ == "__main__":
    print("User Service berjalan di port 5001...")
    app.run(port=5001, debug=True)
