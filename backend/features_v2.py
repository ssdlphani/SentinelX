import math
import re
from collections import Counter

import lief
import numpy as np


def entropy(data):
    if not data:
        return 0.0

    counts = Counter(data)
    total = len(data)

    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )


def extract_string_features(data):
    strings = re.findall(rb"[\x20-\x7f]{5,}", data)

    if not strings:
        return {
            "string_count": 0,
            "average_string_length": 0.0,
            "string_entropy": 0.0
        }

    lengths = [len(s) for s in strings]

    printable = b"".join(strings)

    return {
        "string_count": len(strings),
        "average_string_length": float(np.mean(lengths)),
        "string_entropy": entropy(printable)
    }


def extract_features_v2(data: bytes):

    if not data.startswith(b"MZ"):
        raise ValueError("Not a Windows PE executable")

    try:
        binary = lief.PE.parse(data)
    except Exception as error:
        raise ValueError("Unable to parse PE file") from error

    if binary is None:
        raise ValueError("Invalid PE executable")

    sections = list(binary.sections)
    imports = list(binary.imports)

    optional = binary.optional_header

    entropies = [
        round(section.entropy, 4)
        for section in sections
    ]

    libraries = {}

    for library in imports:
        name = library.name
        libraries.setdefault(name, [])
        libraries[name].extend(list(library.entries))

    features = {
        "file_size": len(data),

        "file_entropy": round(entropy(data), 4),

        "section_count": len(sections),

        "average_section_entropy": round(
            sum(entropies) / len(entropies), 4
        ) if entropies else 0.0,

        "library_count": len(libraries),

        "imports_count": sum(
            len(entries)
            for entries in libraries.values()
        ),

        "exports_count": len(binary.exported_functions),

        "has_signature": int(binary.has_signatures),

        "virtual_size": binary.virtual_size,

        "has_debug": int(binary.has_debug),

        "has_relocations": int(binary.has_relocations),

        "has_resources": int(binary.has_resources),

        "has_tls": int(binary.has_tls),

        "symbols_count": len(binary.symbols),

        "max_section_entropy": max(entropies, default=0),

        "min_section_entropy": min(entropies, default=0),

        "zero_size_sections": sum(
            section.size == 0
            for section in sections
        ),

        "code_size": optional.sizeof_code,

        "headers_size": optional.sizeof_headers,

        "heap_commit": optional.sizeof_heap_commit
    }

    features.update(extract_string_features(data))

    return features