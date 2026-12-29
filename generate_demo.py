import json
from pathlib import Path
from backend.features_v2 import extract_features_v2

samples = [
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\calc.exe"),
    Path(r"C:\Windows\System32\cmd.exe"),
    Path(r"C:\Windows\System32\taskmgr.exe")
]

output = []

for path in samples:

    if not path.exists():
        continue

    features = extract_features_v2(path.read_bytes())

    output.append({
        "name": path.name,
        "expected_class": "Benign",
        "features": features
    })

    print(f"Extracted: {path.name}")

Path("demo").mkdir(exist_ok=True)

Path("demo/samples.json").write_text(
    json.dumps(output, indent=4),
    encoding="utf-8"
)

print(f"Generated {len(output)} demo samples.")