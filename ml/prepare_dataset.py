import json
import math
import random
from pathlib import Path

import pandas as pd
from tqdm import tqdm

DATA_DIR = Path("data/ember2018")
OUTPUT_DIR = Path("data/processed")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

random.seed(42)


def entropy(histogram):
    total = sum(histogram)

    if total == 0:
        return 0.0

    return round(
        -sum(
            (n / total) * math.log2(n / total)
            for n in histogram if n > 0
        ), 4
    )


def extract_features(sample):
    general = sample["general"]
    sections = sample["section"]["sections"]
    imports = sample["imports"]

    return {
        "sha256": sample["sha256"],
        "file_size": general["size"],
        "file_entropy": entropy(sample["histogram"]),
        "section_count": len(sections),
        "average_section_entropy": round(
            sum(round(s["entropy"], 4) for s in sections)
            / len(sections), 4
        ) if sections else 0.0,
        "library_count": len(imports),
        "imports_count": sum(
            len(entries) for entries in imports.values()
        ),
        "exports_count": general["exports"],
        "has_signature": int(general["has_signature"]),
        "label": sample["label"]
    }


def prepare(files, limit_per_class, excluded=None):
    samples = {0: [], 1: []}
    counts = {0: 0, 1: 0}
    seen = set(excluded or [])

    for path in files:
        print(f"\nProcessing {path.name}")

        with path.open("r", encoding="utf-8") as file:
            for line in tqdm(file, unit="samples"):
                sample = json.loads(line)
                label = sample["label"]

                if label not in (0, 1):
                    continue

                sha256 = sample["sha256"]

                if sha256 in seen:
                    continue

                seen.add(sha256)
                counts[label] += 1

                # Reservoir sampling
                if len(samples[label]) < limit_per_class:
                    samples[label].append(
                        extract_features(sample)
                    )
                else:
                    index = random.randrange(counts[label])

                    if index < limit_per_class:
                        samples[label][index] = extract_features(sample)

    df = pd.DataFrame(samples[0] + samples[1])

    return df.sample(
        frac=1, random_state=42
    ).reset_index(drop=True)


train_files = sorted(
    DATA_DIR.glob("train_features_*.jsonl")
)

if not train_files:
    raise FileNotFoundError("EMBER training files not found")

train = prepare(train_files, 50000)

test = prepare(
    [DATA_DIR / "test_features.jsonl"],
    10000,
    excluded=set(train["sha256"])
)

train.to_csv(OUTPUT_DIR / "train.csv", index=False)
test.to_csv(OUTPUT_DIR / "test.csv", index=False)

print("\nDATASET PREPARATION COMPLETE")

print("\nTraining shape:", train.shape)
print(train["label"].value_counts())

print("\nTesting shape:", test.shape)
print(test["label"].value_counts())

print("\nMissing values:")
print(train.isnull().sum())

print("\nSaved to:", OUTPUT_DIR)