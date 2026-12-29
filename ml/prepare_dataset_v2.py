import json
import math
import random
from pathlib import Path

import pandas as pd
from tqdm import tqdm

DATA_DIR = Path("data/ember2018")
OUTPUT_DIR = Path("data/processed_v2")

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
        ),
        4
    )


def extract_features(sample):
    general = sample["general"]
    sections = sample["section"]["sections"]
    imports = sample["imports"]
    optional = sample["header"]["optional"]
    strings = sample["strings"]

    entropies = [
        round(s["entropy"], 4) for s in sections
    ]

    return {
        "sha256": sample["sha256"],

        # Original V1 features
        "file_size": general["size"],
        "file_entropy": entropy(sample["histogram"]),
        "section_count": len(sections),

        "average_section_entropy": round(
            sum(entropies) / len(entropies), 4
        ) if entropies else 0.0,

        "library_count": len(imports),

        "imports_count": sum(
            len(entries) for entries in imports.values()
        ),

        "exports_count": general["exports"],
        "has_signature": int(general["has_signature"]),

        # Additional V2 features
        "virtual_size": general["vsize"],
        "has_debug": general["has_debug"],
        "has_relocations": general["has_relocations"],
        "has_resources": general["has_resources"],
        "has_tls": general["has_tls"],
        "symbols_count": general["symbols"],

        "max_section_entropy": max(entropies, default=0),
        "min_section_entropy": min(entropies, default=0),

        "zero_size_sections": sum(
            s["size"] == 0 for s in sections
        ),

        "code_size": optional["sizeof_code"],
        "headers_size": optional["sizeof_headers"],
        "heap_commit": optional["sizeof_heap_commit"],

        "string_count": strings["numstrings"],
        "average_string_length": strings["avlength"],
        "string_entropy": strings["entropy"],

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

                # Ignore unlabelled samples
                if label not in (0, 1):
                    continue

                sha256 = sample["sha256"]

                # Avoid duplicate samples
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
                        samples[label][index] = extract_features(
                            sample
                        )

    df = pd.DataFrame(samples[0] + samples[1])

    return df.sample(
        frac=1,
        random_state=42
    ).reset_index(drop=True)


def main():
    train_files = sorted(
        DATA_DIR.glob("train_features_*.jsonl")
    )

    test_file = DATA_DIR / "test_features.jsonl"

    if not train_files:
        raise FileNotFoundError(
            "EMBER training files not found"
        )

    if not test_file.exists():
        raise FileNotFoundError(
            "EMBER testing file not found"
        )

    print("=" * 50)
    print("SENTINELX V2 DATASET PREPARATION")
    print("=" * 50)

    print("\nPreparing training dataset...")

    train = prepare(
        train_files,
        limit_per_class=50000
    )

    print("\nPreparing testing dataset...")

    test = prepare(
        [test_file],
        limit_per_class=10000,
        excluded=set(train["sha256"])
    )

    train.to_csv(
        OUTPUT_DIR / "train.csv",
        index=False
    )

    test.to_csv(
        OUTPUT_DIR / "test.csv",
        index=False
    )

    print("\n" + "=" * 50)
    print("DATASET PREPARATION COMPLETE")
    print("=" * 50)

    print("\nTraining shape:", train.shape)
    print(train["label"].value_counts())

    print("\nTesting shape:", test.shape)
    print(test["label"].value_counts())

    print("\nMissing training values:")
    print(train.isnull().sum())

    print("\nMissing testing values:")
    print(test.isnull().sum())

    print("\nInput features:", len(train.columns) - 2)

    print("\nSaved to:", OUTPUT_DIR)


if __name__ == "__main__":
    main()