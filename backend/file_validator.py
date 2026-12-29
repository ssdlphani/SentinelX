import struct

MAX_PUBLIC_SIZE = 10 * 1024 * 1024
MAX_LOCAL_SIZE = 32 * 1024 * 1024


def validate_file(data: bytes, public=False):

    limit = MAX_PUBLIC_SIZE if public else MAX_LOCAL_SIZE

    if not data:
        raise ValueError("Empty file.")

    if len(data) > limit:
        raise ValueError(
            f"File exceeds {limit // (1024 * 1024)} MB."
        )

    if len(data) < 64:
        raise ValueError("Invalid executable header.")

    if data[:2] != b"MZ":
        raise ValueError("Not a Windows PE executable.")

    pe_offset = struct.unpack_from("<I", data, 60)[0]

    if pe_offset < 64 or pe_offset + 24 > len(data):
        raise ValueError("Invalid PE header offset.")

    if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature.")

    return True