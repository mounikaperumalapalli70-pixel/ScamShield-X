import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report


# ==========================================
# 1. LOAD DATASET
# ==========================================

DATA_PATH = "data/scam_dataset.csv"

df = pd.read_csv(DATA_PATH)

print("Dataset loaded successfully!")
print(f"Total samples: {len(df)}")

# Remove missing values
df = df.dropna(subset=["text", "label"])

X = df["text"]
y = df["label"]


# ==========================================
# 2. SPLIT DATA
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)


# ==========================================
# 3. CREATE ML PIPELINE
# ==========================================

model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2)
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    )
])


# ==========================================
# 4. TRAIN
# ==========================================

print("\nTraining ScamShield ML model...")

model.fit(X_train, y_train)


# ==========================================
# 5. EVALUATE
# ==========================================

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n================================")
print("SCAMSHIELD MODEL RESULTS")
print("================================")

print(f"Accuracy: {accuracy:.2%}")

print("\nClassification Report:")
print(classification_report(y_test, predictions))


# ==========================================
# 6. SAVE MODEL
# ==========================================

MODEL_PATH = "models/scam_model.pkl"

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully!")
print(f"Location: {MODEL_PATH}")