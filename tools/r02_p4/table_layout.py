"""ECMA-335 table row layout catalogue, metadata only; unvalidated."""
from .bounds import Rejected, span, le

# Column widths: u2/u4, heap indices s/g/b, simple table index tN,
# coded index cNAME. No row content interpretation for skipped tables.
SCHEMAS = {
0:"u2 s g g g",1:"cResolutionScope s s",2:"u4 s s cTypeDefOrRef t4 t6",
3:"t4",4:"u2 s b",5:"t6",6:"u4 u2 u2 s b t8",7:"t8",8:"u2 u2 s",
9:"t2 cTypeDefOrRef",10:"cMemberRefParent s b",11:"u2 cHasConstant b",
12:"cHasCustomAttribute cCustomAttributeType b",13:"cHasFieldMarshal b",
14:"u2 cHasDeclSecurity b",15:"u2 u4 t2",16:"u4 t4",17:"b",
18:"t2 t20",19:"t20",20:"u2 s cTypeDefOrRef",21:"t2 t23",22:"t23",
23:"u2 s b",24:"u2 t6 cHasSemantics",25:"t2 cMethodDefOrRef cMethodDefOrRef",
26:"s",27:"b",28:"u2 cMemberForwarded s t26",29:"u4 t4",30:"u4 u4",31:"u4",
32:"u4 u2 u2 u2 u2 u4 b s s",33:"u4",34:"u4 u4 u4",
35:"u2 u2 u2 u2 u4 b s s b",36:"u4 t35",37:"u4 u4 u4 t35",
38:"u4 s b",39:"u4 u4 s s cImplementation",40:"u4 u4 s cImplementation",
41:"t2 t2",42:"u2 u2 cTypeOrMethodDef s",43:"cMethodDefOrRef b",
44:"t42 cTypeDefOrRef"
}
CODED = {
"TypeDefOrRef":(2,(2,1,27)), "HasConstant":(2,(4,8,23)),
"HasCustomAttribute":(5,(6,4,1,2,8,9,10,0,14,23,20,17,26,27,32,35,38,39,40,42,44,43)),
"HasFieldMarshal":(1,(4,8)), "HasDeclSecurity":(2,(2,6,32)),
"MemberRefParent":(3,(2,1,26,6,27)), "HasSemantics":(1,(20,23)),
"MethodDefOrRef":(1,(6,10)), "MemberForwarded":(1,(4,6)),
"Implementation":(2,(38,35,39)), "CustomAttributeType":(3,(6,10)),
"ResolutionScope":(2,(0,26,35,1)), "TypeOrMethodDef":(1,(2,6))
}

def layout(data):
    span(len(data),0,24)
    if le(data,0,4)!=0 or data[4:6]!=b"\x02\x00":
        raise Rejected("UNSUPPORTED_TABLE_HEADER")
    if data[7]!=1:
        raise Rejected("INVALID_TABLE_RESERVED_BYTE")
    flags=data[6]
    if flags & ~7:
        raise Rejected("UNSUPPORTED_HEAP_FLAGS")
    valid=le(data,8,8)
    if valid >> 45:
        raise Rejected("UNSUPPORTED_METADATA_TABLES")
    # Pointer tables and edit-and-continue tables are outside this #~ profile.
    if valid & sum(1<<i for i in (3,5,7,19,22,30,31)):
        raise Rejected("UNSUPPORTED_TABLE_PROFILE")
    counts={}
    p=24
    for tid in range(45):
        if valid & (1<<tid):
            counts[tid]=le(data,p,4)
            p+=4
    if counts.get(32,0)>1 or counts.get(35,0)>256:
        raise Rejected("TABLE_ROW_LIMIT")
    def width(col):
        if col in ("u2","u4"):
            return int(col[1:])
        if col in ("s","g","b"):
            return 4 if flags & {"s":1,"g":2,"b":4}[col] else 2
        if col[0]=="t":
            return 4 if counts.get(int(col[1:]),0)>=65536 else 2
        bits,targets=CODED[col[1:]]
        return 4 if max(counts.get(t,0) for t in targets)>=1<<(16-bits) else 2
    regions={}
    for tid,n in counts.items():
        widths=[width(c) for c in SCHEMAS[tid].split()]
        size=sum(widths)
        span(len(data),p,n*size)
        regions[tid]={"offset":p,"row_size":size,"count":n,"widths":widths}
        p+=n*size
    if len(data)-p>3 or any(data[p:]):
        raise Rejected("UNSUPPORTED_TABLE_TRAILING_DATA")
    return regions
