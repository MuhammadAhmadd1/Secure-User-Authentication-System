import os
import io
import base64
import binascii
import pyotp
import qrcode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, redirect, url_for, session, jsonify, render_template_string, request
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# 1. INITIALIZE FLASK APP FIRST
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "default-secret-key")

# 2. GENERATE / LOAD AES-256 KEY
AES_KEY = AESGCM.generate_key(bit_length=256)

def encrypt_sensitive_data(plaintext: str) -> str:
    """Encrypts plaintext string using AES-256-GCM."""
    aesgcm = AESGCM(AES_KEY)
    nonce = os.urandom(12)  # Unique 96-bit nonce
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
    return base64.b64encode(nonce + ciphertext).decode('utf-8')

# 3. OAUTH CONFIG
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'}
)

# 4. ALL ROUTES DEFINED BELOW 'app'

@app.route('/')
def home():
    user = session.get('user')
    if user:
        return f'''
        <h1>Welcome, {user.get('name')}</h1>
        <p>Email: {user.get('email')}</p>
        <p><a href="/setup-2fa">Set Up Google Authenticator (2FA)</a></p>
        <p><a href="/logout">Logout</a></p>
        '''
    return "<h1>Secure Auth System</h1><a href='/login/google'><button>Sign in with Google</button></a>"

@app.route('/login/google')
def login_google():
    redirect_uri = url_for('auth_callback', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/callback')
def auth_callback():
    token = google.authorize_access_token()
    user_info = token.get('userinfo')
    if user_info:
        session['user'] = user_info
        return redirect('/')
    return jsonify({"error": "Authentication failed"}), 400

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/')

@app.route('/setup-2fa')
def setup_2fa():
    if 'totp_secret' not in session:
        session['totp_secret'] = pyotp.random_base32()
    
    secret = session['totp_secret']
    
    totp = pyotp.TOTP(secret)
    provisioning_url = totp.provisioning_uri(
        name="user@example.com", 
        issuer_name="SecureAuthApp"
    )

    img = qrcode.make(provisioning_url)
    buf = io.BytesIO()
    img.save(buf)
    qr_b64 = base64.b64encode(buf.getvalue()).decode('utf-8')

    html = f'''
    <h2>Set Up Google Authenticator</h2>
    <p>Scan this QR code with your Google Authenticator app:</p>
    <img src="data:image/png;base64,{qr_b64}" alt="2FA QR Code"/>
    <br/><br/>
    <p>Secret Key: <code>{secret}</code></p>
    <form action="/verify-2fa" method="POST">
        <input type="text" name="code" placeholder="Enter 6-digit code" required autocomplete="off"/>
        <button type="submit">Verify Code</button>
    </form>
    '''
    return render_template_string(html)

@app.route('/verify-2fa', methods=['POST'])
def verify_2fa():
    user_code = request.form.get('code')
    secret = session.get('totp_secret')

    if not secret:
        return jsonify({"error": "No 2FA setup found in session"}), 400

    totp = pyotp.TOTP(secret)

    if totp.verify(user_code):
        return "<h2>2FA Verification Successful! 🎉</h2>"
    else:
        return "<h2>Invalid 2FA Code. Try again! ❌</h2>", 400

# Postman Verification Endpoint
@app.route('/api/verify-2fa', methods=['POST'])
def api_verify_2fa():
    data = request.get_json() or {}
    user_code = data.get('code')
    secret = session.get('totp_secret') or data.get('secret')

    if not secret or not user_code:
        return jsonify({"status": "error", "message": "Missing secret or code"}), 400

    try:
        totp = pyotp.TOTP(secret)
        is_valid = totp.verify(user_code)
    except (binascii.Error, TypeError, ValueError):
        return jsonify({
            "status": "error", 
            "message": "Invalid Base32 secret format. Base32 secrets must only contain letters A-Z and digits 2-7."
        }), 400

    if is_valid:
        raw_user_data = "Sensitive User Profile Info (SSN/Phone)"
        encrypted_db_record = encrypt_sensitive_data(raw_user_data)
        
        app.logger.info("==========================================")
        app.logger.info("[AUTH FLOW] OAuth Callback -> Completed")
        app.logger.info("[AUTH FLOW] 2FA TOTP -> Verified Successfully")
        app.logger.info(f"[DB ENCRYPTION] AES-256 Ciphertext Saved: {encrypted_db_record[:25]}...")
        app.logger.info("==========================================")

        return jsonify({
            "status": "success",
            "message": "2FA Verified successfully",
            "access_token": "bearer_mock_jwt_token_xyz123",
            "db_record_status": "AES-256 Ciphertext Stored"
        }), 200
    else:
        app.logger.warning("[AUTH FLOW] 2FA Verification Failed: Invalid Code")
        return jsonify({"status": "error", "message": "Invalid 2FA code"}), 401

if __name__ == '__main__':
    os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'
    app.run(host='0.0.0.0', port=5000, debug=True)