"""Bounded file-format metadata only. Unvalidated; do not invoke yet."""
from .bounds import LIMIT, Rejected, span, read, le, uint
from .pe import inspect_header

def layout(data):
    result = inspect_header(data)
    p = le(data,60,4)+4
    opt = p+20
    extent = le(data,p+16,2)
    base = 96 if result["format"]=="PE32" else 112
    count = le(data,opt+base-4,4)
    if count > 16 or count*8 > extent-base:
        raise Rejected("DIRECTORY_COUNT_OUT_OF_BOUNDS")
    headers = le(data,opt+60,4)
    table = opt+extent
    if headers < table+40*result["section_count"] or headers > len(data):
        raise Rejected("INVALID_HEADER_EXTENT")
    sections = []
    for i in range(result["section_count"]):
        s = table+i*40
        sections.append({"virtual_size":le(data,s+8,4),
                         "rva":le(data,s+12,4),
                         "raw_size":le(data,s+16,4),
                         "raw_offset":le(data,s+20,4)})
    dirs = [{"index":i,"address":le(data,opt+base+i*8,4),
             "size":le(data,opt+base+i*8+4,4),
             "address_kind":"FILE_OFFSET" if i==4 else "RVA"}
            for i in range(count)]
    return {**result,"sections":sections,"directories":dirs,"header_size":headers}

def file_region(data, image, rva, size):
    rva,size = uint(rva),uint(size)
    if not size or rva+size > 2**32:
        raise Rejected("INVALID_RVA_RANGE")
    matches = []
    if rva < image["header_size"] and size <= image["header_size"]-rva:
        matches.append(rva)
    for s in image["sections"]:
        delta = rva-s["rva"]
        if 0 <= delta < s["raw_size"] and size <= s["raw_size"]-delta:
            matches.append(s["raw_offset"]+delta)
    if len(matches)!=1:
        raise Rejected("UNMAPPED_OR_AMBIGUOUS_RVA")
    span(len(data),matches[0],size)
    return matches[0],size

def directory(data,image,index):
    index=uint(index)
    if index >= len(image["directories"]):
        return None
    d=image["directories"][index]
    a,n=d["address"],d["size"]
    if a==n==0:
        return None
    if not a or not n:
        raise Rejected("INCONSISTENT_DIRECTORY")
    if index==4:
        span(len(data),a,n)
        return a,n
    return file_region(data,image,a,n)
