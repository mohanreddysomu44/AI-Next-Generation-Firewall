import pandas as pd
from sklearn.preprocessing import MinMaxScaler

# Load merged dataset (Day 3 output)
df = pd.read_csv("c:/Users/mohan/OneDrive/Desktop/AI_NGFW/data/final_dataset.csv")

# Step 1: Convert string labels into binary
# BENIGN -> 0, everything else -> 1
df["label"] = df["label"].apply(lambda x: 0 if str(x).upper() == "BENIGN" else 1)

# Step 2: Drop non-numeric columns (but keep 'label')
drop_cols = ["flow_id", "timestamp", "src_ip", "dst_ip", "protocol"]
df = df.drop(columns=[c for c in drop_cols if c in df.columns])

# Step 3: Separate features and labels
X = df.drop("label", axis=1)
y = df["label"]

# Step 4: Normalize features
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(X)

# Step 5: Rebuild dataset
final_dataset = pd.DataFrame(X_scaled, columns=X.columns)
final_dataset["label"] = y.values

# Step 6: Save cleaned dataset
final_dataset.to_csv("c:/Users/mohan/OneDrive/Desktop/AI_NGFW/data/final_dataset.csv", index=False)

print("Cleaned dataset saved with shape:", final_dataset.shape)
print("Benign samples:", (final_dataset['label'] == 0).sum())
print("Malicious samples:", (final_dataset['label'] == 1).sum())