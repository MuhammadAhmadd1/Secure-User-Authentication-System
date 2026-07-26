import os
import io
import base64
import pyotp
import qrcode
from flask import Flask, redirect, url_for, session, jsonify, render_template_string, request
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

# Load environment variables from .env
load_dotenv()

# Initialize Flask App
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "default-secret-key")

# OAuth Configuration
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'}
)

# --- Routes ---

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

# OAuth Routes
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

# TOTP 2FA Routes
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

    # Generate QR Code in memory as base64 image string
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

if __name__ == '__main__':
    # Allow HTTP for local OAuth development
    os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'
    app.run(port=5000, debug=True)