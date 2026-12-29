import math
from collections import Counter

import lief


def calculate_entropy(data):
    if not data:
        return 0.0

    counts = Counter(data)
    length = len(data)

    return round(
        -sum(
            (count / length) * math.log2(count / length)
            for count in counts.values()
        ),
        4
    )


def extract_features(data: bytes):
    result = {
        "file_size": len(data),
        "file_entropy": calculate_entropy(data),
        "is_pe": False
    }

    if not data.startswith(b"MZ"):
        result["message"] = "Not a Windows PE executable"
        return result

    try:
        binary = lief.PE.parse(data)

        if binary is None:
            result["message"] = "Unable to parse executable"
            return result

        sections = [
            {
                "name": section.name,
                "size": section.size,
                "entropy": round(section.entropy, 4)
            }
            for section in binary.sections
        ]

        libraries = [
            library.name
            for library in binary.imports
        ]

        imports_count = sum(
            len(library.entries)
            for library in binary.imports
        )

        result.update({
            "is_pe": True,
            "architecture": str(binary.header.machine),
            "entry_point": binary.optional_header.addressof_entrypoint,
            "section_count": len(sections),
            "sections": sections,
            "imported_libraries": libraries,
            "library_count": len(libraries),
            "imports_count": imports_count,
            "exports_count": len(binary.exported_functions),
            "has_signature": binary.has_signatures,
            "average_section_entropy": round(
                sum(s["entropy"] for s in sections)
                / len(sections), 4
            ) if sections else 0.0
        })

    except Exception:
        result["message"] = "PE analysis failed"

    return result