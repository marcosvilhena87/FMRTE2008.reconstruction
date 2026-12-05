"""Limited PE/COFF header observations, not executable loading."""
from .bounds import LIMIT, Rejected, span, read, le, uint

def inspect_model(m):
    if "directory" in m:
        d = m["directory"]
        if d["rva"] == d["size"] == 0:
            return {"directory_status": "ABSENT"}
        raise Rejected("UNSUPPORTED_DIRECTORY_MODEL")
    size = uint(m["file_size"])
    for s in m.get("sections", []):
        try:
            span(size, s["raw_offset"], s["raw_size"])
        except Rejected:
            raise Rejected("RAW_RANGE_OUT_OF_BOUNDS") from None
    magic = m["optional_magic"]
    if magic not in (267, 523):
        raise Rejected("UNSUPPORTED_PE_MAGIC")
    if m["section_count"] != len(m["sections"]):
        raise Rejected("SECTION_COUNT_MISMATCH")
    return {"format": "PE32" if magic == 267 else "PE32+",
            "machine": m["machine"], "section_count": m["section_count"],
            "entry_point": m["entry_point"]}

def inspect_header(data):
    if type(data) is not bytes:
        raise Rejected("BYTES_REQUIRED")
    if len(data) > LIMIT:
        raise Rejected("FIXTURE_SIZE_LIMIT")
    if len(data) < 2:
        raise Rejected("TRUNCATED_DOS_HEADER")
    if data[:2] != b"MZ":
        raise Rejected("INVALID_DOS_SIGNATURE_OR_TRUNCATED_HEADER")
    if len(data) < 64:
        raise Rejected("TRUNCATED_DOS_HEADER")
    p = le(data, 60, 4)
    if p < 64 or read(data, p, 4) != b"PE\x00\x00":
        raise Rejected("INVALID_PE_SIGNATURE")
    coff = p + 4
    span(len(data), coff, 20)
    machine, count = le(data, coff, 2), le(data, coff+2, 2)
    optsize = le(data, coff+16, 2)
    opt = coff + 20
    span(len(data), opt, optsize)
    if optsize < 2:
        raise Rejected("TRUNCATED_OPTIONAL_HEADER")
    magic = le(data, opt, 2)
    minimum = {267:96, 523:112}.get(magic)
    if minimum is None:
        raise Rejected("UNSUPPORTED_PE_MAGIC")
    if optsize < minimum:
        raise Rejected("TRUNCATED_OPTIONAL_HEADER")
    table = opt + optsize
    span(len(data), table, count * 40)
    sections = []
    for i in range(count):
        s = table + i * 40
        raw_size, raw_offset = le(data,s+16,4), le(data,s+20,4)
        try:
            if raw_size:
                span(len(data), raw_offset, raw_size)
        except Rejected:
            raise Rejected("RAW_RANGE_OUT_OF_BOUNDS") from None
        sections.append({"raw_offset":raw_offset,"raw_size":raw_size})
    return {"format":"PE32" if magic==267 else "PE32+",
            "machine":machine,"section_count":count,
            "entry_point":le(data,opt+16,4),"sections":sections,
            "status":"PARTIAL_HEADER_ONLY"}
