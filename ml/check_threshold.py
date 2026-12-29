# ml/check_threshold.py: diagnoses the threshold of the saved model. Does NOT retrain or change anything.
import sys, numpy as np, pandas as pd, joblib
sys.argv = [sys.argv[0], "--csv", "data/wustl_iiot_2021.csv", "--split-only"]
import importlib.util
spec = importlib.util.spec_from_file_location("freeze", "ml/freeze_wustl.py")
fz = importlib.util.module_from_spec(spec); spec.loader.exec_module(fz)

df = pd.read_csv("data/wustl_iiot_2021.csv", low_memory=False)
start = pd.to_datetime(df["StartTime"], errors="raise")
att, meta = fz.attack_episodes(df, start)
normal_part = fz.normal_partition(df, start)
part_ep = fz.assign_episodes(att, meta, fz.SEED)
row_part = pd.concat([normal_part, att["episode"].map(part_ep)]).astype(str).reindex(df.index).to_numpy()
va = row_part == "val"
y = (df["Traffic"] != "normal").to_numpy().astype(int)

bundle = joblib.load("models/wustl_rf_seed0.joblib")
rf, feat = bundle["model"], bundle["features"]
X = df[feat].to_numpy(dtype=np.float32)
s = rf.predict_proba(X[va & (y == 0)])[:, 1]
print("validation normal rows:", len(s))
print("share exactly 0:", round((s == 0).mean(), 6))
print("share > 0:", round((s > 0).mean(), 6))
for q in [0.99, 0.995, 0.999]:
    print(f"quantile {q}: {np.quantile(s, q, method='higher'):.6f}")
print("saved threshold:", bundle["threshold"])
