from datasets import load_dataset

print("====================================")
print("   SCAMSHIELD X DATASET DOWNLOADER")
print("====================================")

print("\nDownloading dataset...")

dataset = load_dataset(
    "LHRS-UM-FERI/MENTHOS-dataset-spam"
)

print("\n✅ Dataset downloaded successfully!")

print("\nAvailable splits:")
print(dataset)

print("\nTrain size:")
print(len(dataset["train"]))

print("\nValidation size:")
print(len(dataset["validation"]))

print("\nTest size:")
print(len(dataset["test"]))

print("\nFirst training example:")
print(dataset["train"][0])