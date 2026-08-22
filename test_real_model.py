import joblib


MODEL_PATH = "models/scam_model_real.pkl"

print("==========================================")
print("       SCAMSHIELD X - REAL MODEL TEST")
print("==========================================")

# Load the real trained model
model = joblib.load(MODEL_PATH)


# Test message
message = """
URGENT: Your bank account will be blocked today.
Verify your account immediately by clicking this link
and provide your OTP.
"""


prediction = model.predict([message])[0]

probabilities = model.predict_proba([message])[0]

classes = model.classes_

probability_map = dict(
    zip(classes, probabilities)
)


print("\nMessage:")
print(message)

print("\nPrediction:")
print(prediction)

print("\nModel probabilities:")

for label, probability in probability_map.items():
    print(f"{label}: {probability:.2%}")


if prediction == "scam":
    print("\n🔴 MODEL RESULT: SCAM")
else:
    print("\n🟢 MODEL RESULT: LEGITIMATE")