import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

from model.feature_extraction import extract_features
from model.feature_extraction import FEATURE_ORDER


# ---------------- LOAD DATASET ----------------

data = pd.read_csv("dataset/phishing_dataset.csv")

# Dataset must contain:
# url,label
# http://example.com,0
# http://phishing-site.xyz,1


urls = data["url"]
labels = data["label"]


# ---------------- FEATURE EXTRACTION ----------------

print("Extracting features from URLs...")

X = []

for url in urls:
    features = extract_features(url)
    X.append(features)

X = pd.DataFrame(X, columns=FEATURE_ORDER)


# ---------------- TRAIN TEST SPLIT ----------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    labels,
    test_size=0.2,
    random_state=42
)


# ---------------- MODEL TRAINING ----------------

print("Training Random Forest model...")

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    random_state=42
)

model.fit(X_train, y_train)


# ---------------- MODEL EVALUATION ----------------

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\nModel Accuracy:", accuracy)

print("\nClassification Report:")

print(classification_report(y_test, predictions))


# ---------------- SAVE MODEL ----------------

joblib.dump(model, "model/classifier.pkl")

print("\nModel saved to model/classifier.pkl")