import sqlite3
from cryptography.fernet import Fernet

SECRET_KEY = Fernet.generate_key()
cipher_suite = Fernet(SECRET_KEY)

def encrypt_data(plaintext: str) -> str:
    """Encrypts a plain text string into AES-256 ciphertext."""
    if not plaintext:
        return plaintext
    encrypted_bytes = cipher_suite.encrypt(plaintext.encode('utf-8'))
    return encrypted_bytes.decode('utf-8')

def decrypt_data(ciphertext: str) -> str:
    """Decrypts AES-256 ciphertext back into plain text."""
    if not ciphertext:
        return ciphertext
    decrypted_bytes = cipher_suite.decrypt(ciphertext.encode('utf-8'))
    return decrypted_bytes.decode('utf-8')


if __name__ == "__main__":
   
    sample_secret = "JBSWY3DPEHPK3PXP"
    encrypted = encrypt_data(sample_secret)
    decrypted = decrypt_data(encrypted)

    print(f"Original:  {sample_secret}")
    print(f"Encrypted: {encrypted}")
    print(f"Decrypted: {decrypted}")

   
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    
    cursor.execute("SELECT oauth_id, totp_secret FROM users")
    rows = cursor.fetchall()

    for oauth_id, plain_totp in rows:
        
        if plain_totp and not plain_totp.startswith("gAAAAA"):
            enc_totp = encrypt_data(plain_totp)
            cursor.execute(
                "UPDATE users SET totp_secret = ? WHERE oauth_id = ?",
                (enc_totp, oauth_id)
            )

    conn.commit()
    conn.close()
    print("\nDatabase successfully updated with encrypted TOTP secrets!")