"""CLR declarative metadata and bounded header fields only."""
from .bounds import Rejected, span, le, uint

def inspect_model(m):
    if m.get("directory") == {"rva":0,"size":0}:
        return {"clr_status":"ABSENT"}
    total = uint(m["metadata_size"])
    intervals = []
    for s in m["streams"]:
        try:
            a,b = span(total,s["offset"],s["size"])
        except Rejected:
            raise Rejected("STREAM_OUT_OF_BOUNDS") from None
        if a != b and any(a < y and x < b for x,y in intervals):
            raise Rejected("STREAM_OVERLAP")
        if a != b:
            intervals.append((a,b))
    assembly = m["assembly"]
    return {"flags":m["flags"],"stream_count":len(m["streams"]),
            "assembly_name":assembly["name"],
            "assembly_version":".".join(map(str,assembly["version"]))}

def inspect_header(data, offset, extent):
    """Caller supplies bounded file-relative region, not an RVA resolver."""
    span(len(data),offset,extent)
    if extent < 72 or le(data,offset,4) < 72:
        raise Rejected("TRUNCATED_CLR_HEADER")
    if le(data,offset,4) > extent:
        raise Rejected("CLR_HEADER_OUT_OF_BOUNDS")
    return {"header_size":le(data,offset,4),
            "runtime_major":le(data,offset+4,2),
            "runtime_minor":le(data,offset+6,2),
            "metadata_rva":le(data,offset+8,4),
            "metadata_size":le(data,offset+12,4),
            "flags":le(data,offset+16,4),
            "status":"PARTIAL_HEADER_ONLY",
            "assembly_identity_status":"NOT_PARSED"}
