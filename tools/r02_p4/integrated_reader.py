"""Unvalidated metadata-only integration; no filesystem or execution entry point."""
from .bounds import Rejected, read
from .identity import identify
from .pe_metadata import layout as pe_layout, directory, file_region
from .clr import inspect_header
from .clr_metadata import root
from .table_layout import layout as table_layout
from .assembly_tables import string_at
from .declared_imports import inspect as imports
from .bounds import le

def identities(tables, strings, regions):
    assembly=None
    refs=[]
    for tid in (32,35):
        region=regions.get(tid)
        if region is None:
            continue
        for i in range(region["count"]):
            p=region["offset"]+i*region["row_size"]
            widths=region["widths"]
            values=[]
            for w in widths:
                values.append(le(tables,p,w))
                p+=w
            if tid==32:
                version=values[1:5]
                flags,key,name,culture=values[5:9]
            else:
                version=values[:4]
                flags,key,name,culture=values[4:8]
            text=string_at(strings,name)
            if not text:
                raise Rejected("EMPTY_REFERENCE_NAME")
            row={"name":text,"version":".".join(map(str,version)),
                 "culture":string_at(strings,culture),"flags":flags,
                 "key_blob_index":key,"key_validation":"NOT_PERFORMED"}
            if tid==32:
                assembly=row
            else:
                refs.append(row)
    return {"assembly":assembly,"assembly_refs":refs,
            "identity_scope":"NAME_VERSION_CULTURE_FLAGS_AND_UNVALIDATED_BLOB_INDEX"}

def inspect(data):
    """Pure candidate reader. Do not invoke until ENV-SYN is verified."""
    identity=identify(data)
    image=pe_layout(data)
    native=imports(data,image)
    region=directory(data,image,14)
    result={"identity":identity,"pe":image,"native_imports":native["native_imports"],
            "runtime_use":"NOT_VERIFIED","functional_approval":False}
    if region is None:
        return {**result,"clr_status":"ABSENT"}
    header=inspect_header(data,*region)
    p,n=file_region(data,image,header["metadata_rva"],header["metadata_size"])
    metadata=read(data,p,n)
    desc=root(metadata)
    streams=desc["streams"]
    if "#~" not in streams or "#Strings" not in streams or "#-" in streams:
        raise Rejected("UNSUPPORTED_METADATA_STREAM_PROFILE")
    tables=read(metadata,*streams["#~"])
    strings=read(metadata,*streams["#Strings"])
    if not strings or strings[0]!=0:
        raise Rejected("INVALID_STRINGS_HEAP")
    regions=table_layout(tables)
    return {**result,"clr_status":"PRESENT","clr_header":header,
            "metadata_root":desc,"table_regions":regions,
            **identities(tables,strings,regions)}
