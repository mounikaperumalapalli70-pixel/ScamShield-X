import pandas as pd
import joblib
import time

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

TRAIN_PATH = "data/train_clean.csv"
VAL_PATH = "data/validation_clean.csv"
TEST_PATH = "data/test_clean.csv"

MODEL_PATH = "models/scam_model_real.pkl"

print("==========================================")
print("       SCAMSHIELD X - AI TRAINING")
print("==========================================")

print("\nLoading datasets...")

train_df = pd.read_csv(TRAIN_PATH)
val_df = pd.read_csv(VAL_PATH)
test_df = pd.read_csv(TEST_PATH)

print(f"Training examples:   {len(train_df)}")
print(f"Validation examples: {len(val_df)}")
print(f"Test examples:       {len(test_df)}")

X_train = train_df["text"].fillna("")
y_train = train_df["label"]

X_val = val_df["text"].fillna("")
y_val = val_df["label"]

X_test = test_df["text"].fillna("")
y_test = test_df["label"]

print("\nCreating TF-IDF + Logistic Regression model...")

model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.98,
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42
        )
    )
])

print("\nTraining model...")
print("This may take a few minutes.")

start_time = time.time()

model.fit(X_train, y_train)

training_time = time.time() - start_time

print(f"\nTraining completed in {training_time:.2f} seconds.")

print("\n==========================================")
print("VALIDATION RESULTS")
print("==========================================")

val_predictions = model.predict(X_val)

val_accuracy = accuracy_score(y_val, val_predictions)
val_precision = precision_score(
    y_val, val_predictions, pos_label="scam"
)
val_recall = recall_score(
    y_val, val_predictions, pos_label="scam"
)
val_f1 = f1_score(
    y_val, val_predictions, pos_label="scam"
)

print(f"Accuracy:  {val_accuracy:.4f}")
print(f"Precision: {val_precision:.4f}")
print(f"Recall:    {val_recall:.4f}")
print(f"F1 Score:  {val_f1:.4f}")

print("\n==========================================")
print("FINAL UNSEEN TEST RESULTS")
print("==========================================")

test_predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, test_predictions)

precision = precision_score(
    y_test, test_predictions, pos_label="scam"
)

recall = recall_score(
    y_test, test_predictions, pos_label="scam"
)

f1 = f1_score(
    y_test, test_predictions, pos_label="scam"
)

print(f"\nAccuracy:  {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall:    {recall:.4f}")
print(f"F1 Score:  {f1:.4f}")

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        test_predictions
    )
)

print("\nConfusion Matrix:")

cm = confusion_matrix(
    y_test,
    test_predictions,
    labels=["legitimate", "scam"]
)

print(cm)

print("\nRows = Actual")
print("Columns = Predicted")

print("\n             legitimate   scam")

print(
    f"legitimate     {cm[0][0]:6d}    {cm[0][1]:6d}"
)

print(
    f"scam           {cm[1][0]:6d}    {cm[1][1]:6d}"
)

print("\nSaving model...")

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully!")
print(f"Location: {MODEL_PATH}")

print("\n==========================================")
print("       SCAMSHIELD X MODEL READY")
print("==========================================")