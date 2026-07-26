import os
from flask import Flask, redirect, url_for, session, jsonify
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "default-secret-key")

# Initialize OAuth instance
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid email profile'
    }
)

@app.route('/')
def home():
    user = session.get('user')
    if user:
        return f"<h1>Welcome, {user.get('name')}</h1><p>Email: {user.get('email')}</p><a href='/logout'>Logout</a>"
    return "<h1>OAuth 2.0 Auth System</h1><a href='/login/google'><button>Sign in with Google</button></a>"

# Route Endpoint 1: /login/google
@app.route('/login/google')
def login_google():
    redirect_uri = url_for('auth_callback', _external=True)
    return google.authorize_redirect(redirect_uri)

# Route Endpoint 2: /callback
@app.route('/callback')
def auth_callback():
    token = google.authorize_access_token()
    user_info = token.get('userinfo')

    if user_info:
        session['user'] = user_info
        # Save or update oauth_id in users.db here if needed
        return redirect('/')

    return jsonify({"error": "Authentication failed"}), 400

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/')

if __name__ == '__main__':
    # Allow HTTP for local testing
    os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'
    app.run(port=5000, debug=True)