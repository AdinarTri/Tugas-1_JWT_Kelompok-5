from flask import Flask, jsonify, request
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity
import requests

app = Flask(__name__)

# --- KONFIGURASI JWT ---
app.config["JWT_SECRET_KEY"] = "super-secret-key-auth"
jwt = JWTManager(app)

AUTH_SERVICE_URL = "http://127.0.0.1:5000"

products_db = [
    {"id": 1, "name": "Laptop XYZ", "price": 15000000},
    {"id": 2, "name": "Smartphone ABC", "price": 8000000},
    {"id": 3, "name": "Monitor Ultra", "price": 4500000},
]

@app.route("/products", methods=["GET"])
@jwt_required()
def get_products():
    """
    Endpoint terlindungi untuk mengambil daftar produk.
    Token diverifikasi dan status 'revoked' diperiksa melalui Auth Service.
    """
    
    # 1. Ambil token (yang sudah divalidasi signaturnya oleh @jwt_required)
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
        "msg": f"Daftar produk berhasil diambil oleh user: {current_user}",
        "products": products_db
    }), 200

if __name__ == "__main__":
    print("Product Service berjalan di port 5002...")
    app.run(port=5002, debug=True)
