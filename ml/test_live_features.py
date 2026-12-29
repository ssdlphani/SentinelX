import lief
from pathlib import Path

path = Path(r"C:\Windows\System32\notepad.exe")

binary = lief.PE.parse(path.read_bytes())

if binary is None:
    raise RuntimeError("Unable to parse PE file")

print("LIEF VERSION:", lief.__version__)

print("\nBINARY PROPERTIES")

properties = [
    "virtual_size",
    "has_debug",
    "has_relocations",
    "has_resources",
    "has_tls",
    "has_signatures",
    "symbols",
    "imports",
    "exported_functions",
    "sections"
]

for name in properties:
    try:
        value = getattr(binary, name)

        if name in [
            "symbols",
            "imports",
            "exported_functions",
            "sections"
        ]:
            value = len(value)

        print(f"{name}: {value}")

    except Exception as error:
        print(f"{name}: ERROR - {error}")

print("\nOPTIONAL HEADER")

header = binary.optional_header

properties = [
    "sizeof_code",
    "sizeof_headers",
    "sizeof_heap_commit",
    "sizeof_image"
]

for name in properties:
    try:
        print(f"{name}: {getattr(header, name)}")
    except Exception as error:
        print(f"{name}: ERROR - {error}")

print("\nSECTION DETAILS")

for section in binary.sections:
    print(
        section.name,
        section.size,
        section.entropy
    )

print("\nCOMPATIBILITY TEST COMPLETE")