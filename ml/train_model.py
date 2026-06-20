import os
import sys
import json
import joblib
import pandas as pd
from datetime import datetime

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    accuracy_score,
    confusion_matrix,
)
from sklearn.preprocessing import LabelEncoder

# Allow imports from project root
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.feature_extractor import extract_features, FEATURE_ORDER


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

DATASET_PATH          = "datasets/master_urls.csv"
MODEL_PATH            = "models/phishing_model.pkl"
ENCODER_PATH          = "models/label_encoder.pkl"
FEATURE_IMPORTANCE_PATH = "models/feature_importance.csv"
METADATA_PATH         = "models/model_metadata.json"


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

EXPECTED_LABELS = {"safe", "phishing", "malware", "defacement"}


# ---------------------------------------------------------------------------
# Step 1 — Load Dataset
# ---------------------------------------------------------------------------

print("\n" + "="*60)
print("PHISHGUARD AI — TRAINING PIPELINE")
print("="*60)

print("\n[1/6] Loading dataset...")

if not os.path.exists(DATASET_PATH):
    raise FileNotFoundError(
        f"Dataset not found at '{DATASET_PATH}'. "
        "Please place master_urls.csv in the datasets/ folder."
    )

df = pd.read_csv(DATASET_PATH)

print(f"  Loaded  : {len(df):,} total rows")
print(f"  Columns : {list(df.columns)}")


# ---------------------------------------------------------------------------
# Step 2 — Validate & Clean Labels
# ---------------------------------------------------------------------------

print("\n[2/6] Validating labels...")

# Drop rows with missing url or label
before = len(df)
df = df.dropna(subset=["url", "label"])
dropped = before - len(df)
if dropped:
    print(f"  Dropped {dropped:,} rows with missing url/label")

# Normalize label casing
df["label"] = df["label"].str.strip().str.lower()

# Warn and filter unexpected labels
actual_labels = set(df["label"].unique())
unexpected = actual_labels - EXPECTED_LABELS

if unexpected:
    print(f"  WARNING: Unexpected labels found and removed: {unexpected}")
    df = df[df["label"].isin(EXPECTED_LABELS)]
    print(f"  Filtered to {len(df):,} clean rows")

print(f"  Final rows : {len(df):,}")
print(f"  Classes    : {sorted(df['label'].unique())}")
print("\n  Label Distribution:")
for label, count in df["label"].value_counts().items():
    pct = count / len(df) * 100
    print(f"    {label:<15}: {count:>8,}  ({pct:.1f}%)")


# ---------------------------------------------------------------------------
# Step 3 — Feature Extraction
# ---------------------------------------------------------------------------

print("\n[3/6] Extracting features...")

feature_rows = []
failed = 0

for index, row in df.iterrows():
    url = str(row["url"])
    try:
        features = extract_features(url)
        features["label"] = row["label"]
        feature_rows.append(features)
    except Exception as e:
        failed += 1
        continue

if failed:
    print(f"  Skipped {failed:,} URLs due to extraction errors")

feature_df = pd.DataFrame(feature_rows)
print(f"  Feature rows created : {len(feature_df):,}")
print(f"  Features per URL     : {len(FEATURE_ORDER)}")


# ---------------------------------------------------------------------------
# Step 4 — Prepare X and y
# ---------------------------------------------------------------------------

print("\n[4/6] Preparing training data...")

# Enforce canonical column order — must match FEATURE_ORDER exactly
# This guarantees training and prediction use the same feature layout
missing_cols = [f for f in FEATURE_ORDER if f not in feature_df.columns]
if missing_cols:
    raise KeyError(
        f"Missing feature columns in training data: {missing_cols}. "
        "Check feature_extractor.py for consistency."
    )

X = feature_df[FEATURE_ORDER]   # Canonical order enforced here
y = feature_df["label"]

print(f"  Feature columns ({len(X.columns)}) : {list(X.columns)}")

# Encode labels
print("\n  Encoding labels...")
encoder = LabelEncoder()
y_encoded = encoder.fit_transform(y)
print(f"  Encoded classes : {list(encoder.classes_)}")

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y_encoded,
    test_size=0.20,
    random_state=42,
    stratify=y_encoded
)

print(f"\n  Training samples : {len(X_train):,}")
print(f"  Testing samples  : {len(X_test):,}")


# ---------------------------------------------------------------------------
# Step 5 — Train Model
# ---------------------------------------------------------------------------

print("\n[5/6] Training Random Forest Classifier...")
print("  (This may take a few minutes on large datasets)\n")

start_time = datetime.now()

model = RandomForestClassifier(
    n_estimators=300,
    max_depth=25,
    min_samples_split=5,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=-1,          # Use all available CPU cores
    verbose=1,
)

model.fit(X_train, y_train)

training_duration = (datetime.now() - start_time).seconds
print(f"\n  Training complete in {training_duration}s")


# ---------------------------------------------------------------------------
# Step 6 — Evaluate
# ---------------------------------------------------------------------------

print("\n[6/6] Evaluating model...\n")

predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)

print(f"  Accuracy : {accuracy * 100:.2f}%\n")

print("  Classification Report:\n")
print(
    classification_report(
        y_test,
        predictions,
        target_names=encoder.classes_
    )
)

print("  Confusion Matrix:")
cm = confusion_matrix(y_test, predictions)
print(f"\n  Labels : {list(encoder.classes_)}")
print(f"  {cm}\n")


# ---------------------------------------------------------------------------
# Feature Importance
# ---------------------------------------------------------------------------

print("  Top Feature Importances:\n")

importance_df = pd.DataFrame({
    "feature":    X.columns,
    "importance": model.feature_importances_,
})
importance_df = importance_df.sort_values("importance", ascending=False).reset_index(drop=True)

for i, row in importance_df.head(10).iterrows():
    bar = "█" * int(row["importance"] * 200)
    print(f"  {i+1:>2}. {row['feature']:<28} {row['importance']:.4f}  {bar}")

importance_df.to_csv(FEATURE_IMPORTANCE_PATH, index=False)
print(f"\n  Feature importance saved -> {FEATURE_IMPORTANCE_PATH}")


# ---------------------------------------------------------------------------
# Save Artifacts
# ---------------------------------------------------------------------------

print("\n  Saving model artifacts...")

os.makedirs("models", exist_ok=True)

joblib.dump(model,   MODEL_PATH)
joblib.dump(encoder, ENCODER_PATH)

print(f"  Model saved   -> {MODEL_PATH}")
print(f"  Encoder saved -> {ENCODER_PATH}")

# Save metadata — great for README and debugging
metadata = {
    "trained_at":      datetime.now().isoformat(),
    "total_samples":   len(feature_df),
    "train_samples":   len(X_train),
    "test_samples":    len(X_test),
    "accuracy":        round(accuracy * 100, 2),
    "classes":         list(encoder.classes_),
    "feature_count":   len(FEATURE_ORDER),
    "features":        FEATURE_ORDER,
    "training_time_s": training_duration,
    "model_params":    model.get_params(),
}

with open(METADATA_PATH, "w") as f:
    json.dump(metadata, f, indent=2)

print(f"  Metadata saved -> {METADATA_PATH}")


# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

print("\n" + "="*60)
print("TRAINING PIPELINE COMPLETE")
print(f"  Accuracy     : {accuracy * 100:.2f}%")
print(f"  Model        : {MODEL_PATH}")
print(f"  Classes      : {list(encoder.classes_)}")
print(f"  Features     : {len(FEATURE_ORDER)}")
print(f"  Train time   : {training_duration}s")
print("="*60 + "\n")