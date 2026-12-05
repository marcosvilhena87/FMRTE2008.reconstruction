"""Names in native import descriptors only. No dependency loading."""
from .bounds import Rejected, read, le
from .pe_metadata import directory, file_region

def name_at(data,image,rva):
    out=bytearray()
    for i in range(256):
        p,_=file_region(data,image,rva+i,1)
        b=data[p]
        if b==0:
            if not out:
                raise Rejected("EMPTY_REFERENCE_NAME")
            try:
                return out.decode("ascii")
            except UnicodeError:
                raise Rejected("INVALID_IMPORT_NAME") from None
        out.append(b)
    raise Rejected("IMPORT_NAME_LIMIT")

def inspect(data,image):
    region=directory(data,image,1)
    if region is None:
        return {"native_imports":[],"runtime_use":"NOT_VERIFIED"}
    p,n=region
    if n<20 or n%20 or n//20>256:
        raise Rejected("UNSUPPORTED_IMPORT_EXTENT")
    names=[]
    for i in range(n//20):
        q=p+20*i
        if read(data,q,20)==bytes(20):
            return {"native_imports":names,"runtime_use":"NOT_VERIFIED"}
        rva=le(data,q+12,4)
        if not rva:
            raise Rejected("MISSING_IMPORT_NAME")
        names.append(name_at(data,image,rva))
    raise Rejected("UNTERMINATED_IMPORT_DESCRIPTORS")
