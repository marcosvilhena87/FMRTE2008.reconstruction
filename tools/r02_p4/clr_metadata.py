"""Metadata root and stream descriptors; no method body reads."""
from .bounds import LIMIT, Rejected, span, read, le
from .clr import inspect_header
from .pe_metadata import directory, file_region

def align4(n):
    return (n+3)&~3

def root(data):
    if type(data) is not bytes or len(data)>LIMIT:
        raise Rejected("INVALID_METADATA_BUFFER")
    if read(data,0,4)!=b"BSJB":
        raise Rejected("INVALID_METADATA_SIGNATURE")
    n=le(data,12,4)
    if not n or n>1024:
        raise Rejected("INVALID_VERSION_LENGTH")
    version=read(data,16,n)
    if b"\x00" not in version:
        raise Rejected("UNTERMINATED_VERSION")
    p=align4(16+n)
    count=le(data,p+2,2)
    p+=4
    if count>64:
        raise Rejected("STREAM_COUNT_LIMIT")
    streams={}
    for _ in range(count):
        off,size=le(data,p,4),le(data,p+4,4)
        name_start=p+8
        name_end=data.find(b"\x00",name_start,min(len(data),name_start+32))
        if name_end<0:
            raise Rejected("UNTERMINATED_STREAM_NAME")
        try:
            name=data[name_start:name_end].decode("ascii")
        except UnicodeError:
            raise Rejected("INVALID_STREAM_NAME") from None
        if not name or name in streams:
            raise Rejected("DUPLICATE_OR_EMPTY_STREAM_NAME")
        span(len(data),off,size)
        streams[name]=(off,size)
        p=align4(name_end+1)
        span(len(data),0,p)
    intervals=[]
    for off,size in streams.values():
        if off<p:
            raise Rejected("STREAM_OVERLAPS_ROOT")
        if size and any(off<end and start<off+size for start,end in intervals):
            raise Rejected("STREAM_OVERLAP")
        if size:
            intervals.append((off,off+size))
    try:
        version_text=version.split(b"\x00",1)[0].decode("ascii","strict")
    except UnicodeError:
        raise Rejected("INVALID_METADATA_VERSION") from None
    return {"version":version_text,"streams":streams}

def inspect(data,image):
    region=directory(data,image,14)
    if region is None:
        return {"clr_status":"ABSENT"}
    header=inspect_header(data,*region)
    p,n=file_region(data,image,header["metadata_rva"],header["metadata_size"])
    metadata=read(data,p,n)
    return {"clr_status":"PRESENT","header":header,"root":root(metadata)}
