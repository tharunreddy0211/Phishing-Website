# security/encryption.py

from cryptography.fernet import Fernet

# 🔑 Fixed valid Fernet key (already base64 encoded)
SECRET_KEY = b'5ZkK3x0rjv9hXQnYl2dPqT8sW4eR7uC1mN6aBfG5HkI='

cipher = Fernet(SECRET_KEY)

def encrypt_data(data):
    return cipher.encrypt(data.encode()).decode()