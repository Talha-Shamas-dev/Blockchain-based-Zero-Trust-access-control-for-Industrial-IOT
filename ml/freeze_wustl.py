# ml/freeze_wustl.py
# Freezes the WUSTL Random Forest exactly as the seed-0 v2 experiment:
# same attack episodes, same v2 split (normal 1-minute blocks, hour-stratified, NORMAL_SEED=0),
# same 41 features, same RF parameters, threshold = validation normal rows at 0.5% FPR.
import argparse, hashlib, json, os, platform, sys
import numpy as np
import pandas as pd

GAP_SECONDS = 60
BLOCK_SECONDS = 60
NORMAL_SEED = 0
MIN_TEST_ROWS = 10
TEST_EPISODE_FRAC = 0.3
SEED = 0
FPR_TARGET = 0.005
EXPECT = dict(episodes=14, train=784369, val=114177, test=295918,
              normal_train=762261, normal_test=231010)
THRESHOLD_EXPECTED = 0.001858   # seed-0 0.5% run; validation FPR there was 0.004309
LEAK = {"StartTime", "LastTime", "SrcAddr", "DstAddr", "sIpId", "dIpId", "Target", "Traffic"}

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def attack_episodes(df, start):
    att = df.loc[df["Traffic"] != "normal", ["Traffic"]].copy()
    att["t"] = start[att.index]
    att = att.sort_values("t")
    gap = att["t"].diff().dt.total_seconds()
    att["episode"] = ((att["Traffic"] != att["Traffic"].shift()) | (gap > GAP_SECONDS)).cumsum()
    meta = att.groupby("episode").agg(cls=("Traffic", "first"), start=("t", "min"),
                                      end=("t", "max"), rows=("t", "size"))
    return att, meta

def normal_partition(df, start):
    normal_idx = df.index[df["Traffic"] == "normal"]
    ns = start.loc[normal_idx]
    block = ((ns - start.min()).dt.total_seconds() // BLOCK_SECONDS).astype(int)
    blk = pd.DataFrame({"block": block.to_numpy(), "hour": ns.dt.hour.to_numpy()}, index=normal_idx)
    size = blk.groupby("block").size()
    block_hour = blk.groupby("block")["hour"].first()
    rng = np.random.default_rng(NORMAL_SEED)
    block_part = {}
    for h in sorted(block_hour.unique()):
        bs = size[block_hour[block_hour == h].index]
        perm = rng.permutation(bs.index.to_numpy())
        cum = bs.loc[perm].cumsum().to_numpy() / bs.sum()
        for b, c in zip(perm, cum):
            block_part[int(b)] = "train" if c <= 0.70 else ("val" if c <= 0.80 else "test")
    return blk["block"].map(block_part)

def assign_episodes(att, meta, seed):
    rng = np.random.default_rng(seed)
    ep_class = att.groupby("episode")["Traffic"].first()
    part = {}
    for cls in sorted(ep_class.unique()):
        eps = [int(e) for e in ep_class[ep_class == cls].index]
        pool = [e for e in eps if meta.loc[e, "rows"] >= MIN_TEST_ROWS]
        for e in eps:
            if e not in pool:
                part[e] = "train"
        if len(pool) < 2:
            for e in pool:
                part[e] = "train"
            continue
        order = [int(e) for e in rng.permutation(pool)]
        k = max(1, int(np.ceil(TEST_EPISODE_FRAC * len(pool))))
        for e in order[:k]:
            part[e] = "test"
        for e in order[k:]:
            part[e] = "train"
    return part

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--out", default="models")
    ap.add_argument("--split-only", action="store_true")
    args = ap.parse_args()

    cols = ["StartTime", "Traffic"] if args.split_only else None
    df = pd.read_csv(args.csv, low_memory=False, usecols=cols)
    start = pd.to_datetime(df["StartTime"], errors="raise")
    att, meta = attack_episodes(df, start)
    print("episode sizes:", meta["rows"].tolist())
    assert len(meta) == EXPECT["episodes"], f"episodes {len(meta)} != {EXPECT['episodes']}"

    normal_part = normal_partition(df, start)
    part_ep = assign_episodes(att, meta, SEED)
    row_part = pd.concat([normal_part, att["episode"].map(part_ep)]).astype(str).reindex(df.index).to_numpy()
    tr, va, te = row_part == "train", row_part == "val", row_part == "test"
    y = (df["Traffic"] != "normal").to_numpy().astype(int)
    assert not (va & (y == 1)).any(), "attack rows landed in validation"
    counts = dict(episodes=len(meta), train=int(tr.sum()), val=int(va.sum()), test=int(te.sum()),
                  normal_train=int((tr & (y == 0)).sum()), normal_test=int((te & (y == 0)).sum()))
    print("split counts:", counts)
    for k, v in EXPECT.items():
        assert counts[k] == v, f"split mismatch on {k}: got {counts[k]}, expected {v}"
    print("SPLIT MATCHES the seed-0 v2 experiment")
    if args.split_only:
        return

    from sklearn.ensemble import RandomForestClassifier
    import joblib, sklearn
    feat = [c for c in df.columns if c not in LEAK and pd.api.types.is_numeric_dtype(df[c])]
    assert len(feat) == 41, f"expected 41 features, got {len(feat)}"
    X = df[feat].to_numpy(dtype=np.float32)
    rf = RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_leaf=5,
                                class_weight="balanced", random_state=SEED, n_jobs=-1)
    rf.fit(X[tr], y[tr])
    scores = rf.predict_proba(X)[:, 1]
    neg_va = va & (y == 0)
    thr = float(np.quantile(scores[neg_va], 1 - FPR_TARGET, method="higher"))
    val_fpr = float((scores[neg_va] > thr).mean())
    print(f"threshold {thr:.6f} (earlier run {THRESHOLD_EXPECTED}) | validation FPR {val_fpr:.6f} (earlier 0.004309)")
    assert val_fpr <= FPR_TARGET + 1e-12, "validation FPR above target"

    os.makedirs(args.out, exist_ok=True)
    model_path = os.path.join(args.out, "wustl_rf_seed0.joblib")
    joblib.dump({"model": rf, "features": feat, "threshold": thr,
                 "rule": "alert if score > threshold", "fpr_target": FPR_TARGET}, model_path, compress=3)
    info = dict(csv_sha256=sha256(args.csv), model_sha256=sha256(model_path), features=feat,
                threshold=thr, val_fpr=val_fpr, counts=counts,
                rf=dict(n_estimators=100, max_depth=20, min_samples_leaf=5,
                        class_weight="balanced", random_state=SEED),
                versions=dict(python=sys.version.split()[0], numpy=np.__version__,
                              pandas=pd.__version__, sklearn=sklearn.__version__),
                platform=platform.platform())
    with open(os.path.join(args.out, "wustl_rf_seed0.json"), "w") as f:
        json.dump(info, f, indent=1)
    print("saved", model_path, "and wustl_rf_seed0.json")

if __name__ == "__main__":
    main()
