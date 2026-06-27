from flask import Flask, render_template, request, redirect, session, url_for
import sqlite3
import joblib
import csv
import os
from datetime import datetime
import pandas as pd
from werkzeug.security import generate_password_hash, check_password_hash

from model.feature_extraction import extract_features_with_names, explain_features
from model.cybersecurity_checks import security_analysis
from security.encryption import encrypt_data

app = Flask(__name__)
app.secret_key = "secret123"

DB = "users.db"

# Load ML model
model = joblib.load("model/classifier.pkl")


# ---------------- DATABASE ----------------
def create_user_table():
    conn = sqlite3.connect(DB)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    """)

    conn.commit()
    conn.close()


create_user_table()


# ---------------- REGISTER ----------------
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        hashed = generate_password_hash(password)

        conn = sqlite3.connect(DB)
        cursor = conn.cursor()

        try:
            cursor.execute(
                "INSERT INTO users(username,password) VALUES (?,?)",
                (username, hashed)
            )

            conn.commit()
            conn.close()

            return redirect("/login")

        except:
            conn.close()
            return "User already exists"

    return render_template("register.html")


# ---------------- LOGIN ----------------
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect(DB)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT password FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user[0], password):
            session["user"] = username
            return redirect("/")

        return "Invalid username or password"

    return render_template("login.html")


# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ---------------- HOME ----------------
@app.route("/")
def home():
    if "user" not in session:
        return redirect("/login")

    return render_template("home.html")


# ---------------- DETECT PAGE ----------------
@app.route("/detect")
def detect():
    if "user" not in session:
        return redirect("/login")

    return render_template("detect.html")


# ---------------- PREDICTION ----------------
@app.route("/predict", methods=["POST"])
def predict():

    if "user" not in session:
        return redirect("/login")

    url = request.form["url"]

    # Normalize URL
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    # Feature extraction
    feature_dict = extract_features_with_names(url)
    features = list(feature_dict.values())

    # Explain features
    reasons = explain_features(feature_dict)

    # Cybersecurity checks
    security_score = security_analysis(url)

    try:
        # ML prediction
        prob = model.predict_proba([features])[0][1]
        ml_score = prob * 100
    except:
        return "Error in prediction model"

    # Risk calculation
    risk_score = ml_score + security_score
    risk_score = min(risk_score, 100)
    risk_score = round(risk_score, 2)

    # Classification
    if risk_score >= 60:
        result = "🚨 Phishing Website Detected"
        risk_level = "High Risk"
        prediction_value = 1

    elif risk_score >= 30:
        result = "⚠ Suspicious Website"
        risk_level = "Medium Risk"
        prediction_value = 1

    else:
        result = "✅ Legitimate Website"
        risk_level = "Low Risk"
        prediction_value = 0

    # Encrypt URL
    encrypted_url = encrypt_data(url)

    # Save results
    file_exists = os.path.isfile("checked_urls.csv")

    with open("checked_urls.csv", "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        if not file_exists:
            writer.writerow(["Timestamp", "EncryptedURL", "Prediction", "RiskScore"])

        writer.writerow([
            datetime.now(),
            encrypted_url,
            prediction_value,
            risk_score
        ])

    return render_template(
        "result.html",
        url=url,
        result=result,
        risk_score=risk_score,
        risk_level=risk_level,
        features=feature_dict,
        reasons=reasons
    )


# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    if os.path.exists("checked_urls.csv"):
        df = pd.read_csv("checked_urls.csv")

        total = len(df)
        phishing = len(df[df["Prediction"] == 1])
        legitimate = total - phishing
    else:
        total = phishing = legitimate = 0

    return render_template(
        "dashboard.html",
        total=total,
        phishing=phishing,
        legitimate=legitimate
    )


# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)