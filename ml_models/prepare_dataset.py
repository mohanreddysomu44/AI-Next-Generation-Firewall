import glob
import pandas as pd

path = "c:/Users/mohan/OneDrive/Desktop/AI_NGFW/data/cic_ids2017/"
all_files = glob.glob(path + "*.csv")

print("Found files:", all_files)  # Debug

dfs = []
for file in all_files:
    print("Reading:", file)       # Debug
    df = pd.read_csv(file)
    if "Label" in df.columns:
        df["label"] = df["Label"].apply(lambda x: 0 if x=="BENIGN" else 1)
        df = df.drop("Label", axis=1)
    dfs.append(df)

if not dfs:
    raise ValueError("No CSV files loaded. Check your path and file extensions.")

final_dataset = pd.concat(dfs, ignore_index=True)
final_dataset.to_csv("c:/Users/mohan/OneDrive/Desktop/AI_NGFW/data/final_dataset.csv", index=False)
print("Final dataset saved with shape:", final_dataset.shape)