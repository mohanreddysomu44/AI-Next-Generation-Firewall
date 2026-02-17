import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix

# Step 1: Load cleaned dataset (Day 4 output)
df = pd.read_csv("c:/Users/mohan/OneDrive/Desktop/AI_NGFW/data/final_dataset.csv")

X = df.drop("label", axis=1).values
y = df["label"].values

# Step 2: Train/Test split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# Step 3: Build Isolation Forest model
# contamination = proportion of anomalies (malicious flows) in dataset
contamination_ratio = (y_train.sum() / len(y_train))

iso_forest = IsolationForest(
    n_estimators=100,
    max_samples='auto',
    contamination=contamination_ratio,
    random_state=42,
    n_jobs=-1
)

# Step 4: Train model
iso_forest.fit(X_train)

# Step 5: Predict anomalies (-1 = anomaly, 1 = normal)
y_pred = iso_forest.predict(X_test)

# Convert predictions to match labels (0 = benign, 1 = malicious)
y_pred = [0 if p == 1 else 1 for p in y_pred]

# Step 6: Evaluate model
print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# Step 7: Save model
import joblib
joblib.dump(iso_forest, "c:/Users/mohan/OneDrive/Desktop/AI_NGFW/ml_models/isolation_forest_model.pkl")
print("\nModel saved as isolation_forest_model.pkl")