import json
from pathlib import Path

from backend.predictor import predict_file

files = [
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\calc.exe",
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\System32\mspaint.exe",
    r"C:\Windows\System32\taskmgr.exe"
]

for filename in files:

    path = Path(filename)

    if not path.exists():
        print(f"\nSkipping: {path.name}")
        continue

    print("\n" + "=" * 50)
    print("FILE:", path.name)
    print("=" * 50)

    try:
        result = predict_file(path.read_bytes())

        print("Prediction:", result["prediction"])
        print("Malware probability:",
              result["malware_probability"], "%")
        print("Features extracted:",
              result["feature_count"])

        print("\nTOP 5 DETECTION INDICATORS")

        print(json.dumps(
            result["indicators"][:5],
            indent=4
        ))

    except Exception as error:
        print("ERROR:", error)