"""Restricted #~ tables profile for independently authored synthetic metadata.
Only Assembly (0x20) and AssemblyRef (0x23) rows supported; other tables reject.
No method rows, IL, loading, or resolution.
"""
from .bounds import Rejected, span, read, le, uint

def string_at(heap,i):
    i=uint(i)
    if i>=len(heap):
        raise Rejected("STRING_INDEX_OUT_OF_BOUNDS")
    end=heap.find(b"\x00",i,min(len(heap),i+1024))
    if end<0:
        raise Rejected("UNTERMINATED_METADATA_STRING")
    try:
        return heap[i:end].decode("utf-8")
    except UnicodeError:
        raise Rejected("INVALID_METADATA_STRING") from None

def inspect(tables,strings):
    span(len(tables),0,24)
    if le(tables,0,4)!=0 or tables[4:6]!=b"\x02\x00":
        raise Rejected("UNSUPPORTED_TABLE_HEADER")
    if tables[7]!=1:
        raise Rejected("INVALID_TABLE_RESERVED_BYTE")
    heap_flags=tables[6]
    if heap_flags & ~7:
        raise Rejected("UNSUPPORTED_HEAP_FLAGS")
    sw=4 if heap_flags&1 else 2
    bw=4 if heap_flags&4 else 2
    valid=le(tables,8,8)
    allowed=(1<<32)|(1<<35)
    if valid & ~allowed:
        raise Rejected("UNSUPPORTED_METADATA_TABLES")
    p=24
    counts={}
    for tid in (32,35):
        if valid & (1<<tid):
            counts[tid]=le(tables,p,4)
            p+=4
    if counts.get(32,0)>1 or counts.get(35,0)>256:
        raise Rejected("TABLE_ROW_LIMIT")
    assembly=None
    refs=[]
    for tid in (32,35):
        for _ in range(counts.get(tid,0)):
            width=(16+bw+2*sw) if tid==32 else (12+2*bw+2*sw)
            span(len(tables),p,width)
            v=p+4 if tid==32 else p
            version=".".join(str(le(tables,v+2*i,2)) for i in range(4))
            name_index=p+(16 if tid==32 else 12)+bw
            name=string_at(strings,le(tables,name_index,sw))
            if not name:
                raise Rejected("EMPTY_REFERENCE_NAME")
            culture=string_at(strings,le(tables,name_index+sw,sw))
            row={"name":name,"version":version,"culture":culture,
                 "flags":le(tables,p+(12 if tid==32 else 8),4)}
            if tid==32:
                assembly=row
            else:
                refs.append(row)
            p+=width
    return {"assembly":assembly,"assembly_refs":refs,
            "identity_scope":"NAME_VERSION_CULTURE_FLAGS_ONLY",
            "runtime_use":"NOT_VERIFIED"}
