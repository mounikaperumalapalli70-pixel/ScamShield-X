from datasets import load_dataset
import pandas as pd

print("==========================================")
print("   SCAMSHIELD X - DATA PREPARATION")
print("==========================================")

print("\nLoading MENTHOS dataset...")

dataset = load_dataset("LHRS-UM-FERI/MENTHOS-dataset-spam")

# Convert Hugging Face splits to pandas
train_df = dataset["train"].to_pandas()
val_df = dataset["validation"].to_pandas()
test_df = dataset["test"].to_pandas()

# Convert labels
# 0 = legitimate/ham
# 1 = scam/spam

train_df["label"] = train_df["label"].map({
    0: "legitimate",
    1: "scam"
})

val_df["label"] = val_df["label"].map({
    0: "legitimate",
    1: "scam"
})

test_df["label"] = test_df["label"].map({
    0: "legitimate",
    1: "scam"
})

# Remove empty messages
train_df = train_df.dropna(subset=["text"])
val_df = val_df.dropna(subset=["text"])
test_df = test_df.dropna(subset=["text"])

# Remove duplicate text inside each split
train_df = train_df.drop_duplicates(subset=["text"])
val_df = val_df.drop_duplicates(subset=["text"])
test_df = test_df.drop_duplicates(subset=["text"])

# Save prepared datasets
train_df.to_csv("data/train_clean.csv", index=False)
val_df.to_csv("data/validation_clean.csv", index=False)
test_df.to_csv("data/test_clean.csv", index=False)

print("\n✅ Dataset preparation complete!")

print("\nTRAIN:")
print(train_df["label"].value_counts())

print("\nVALIDATION:")
print(val_df["label"].value_counts())

print("\nTEST:")
print(test_df["label"].value_counts())

print("\nFiles created:")
print("data/train_clean.csv")
print("data/validation_clean.csv")
print("data/test_clean.csv")