import joblib


MODEL_PATH = "models/scam_model.pkl"

# Load trained model
model = joblib.load(MODEL_PATH)


def predict_message(message):
    prediction = model.predict([message])[0]

    probabilities = model.predict_proba([message])[0]

    classes = model.classes_

    probability_map = dict(zip(classes, probabilities))

    return prediction, probability_map


# Test message
message = """
URGENT: Your bank account will be blocked today.
Verify your account immediately by clicking this link
and provide your OTP.
"""

prediction, probabilities = predict_message(message)

print("\n================================")
print("SCAMSHIELD AI TEST")
print("================================")

print(f"\nMessage:\n{message}")

print(f"\nPrediction: {prediction}")

print("\nModel probabilities:")

for label, probability in probabilities.items():
    print(f"{label}: {probability:.2%}")