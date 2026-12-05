"""Declarative references only; no resolution or binary table decoding."""
from .bounds import Rejected

def inspect_model(m):
    managed, native = m["assembly_refs"], m["native_imports"]
    identities = set()
    names = set()
    for r in managed:
        name, version = r["name"], r["version"]
        if not isinstance(name,str) or not name.strip():
            raise Rejected("EMPTY_REFERENCE_NAME")
        if len(version)!=4 or any(type(v) is not int or not 0<=v<=65535 for v in version):
            raise Rejected("INVALID_REFERENCE_VERSION")
        names.add(name)
        identities.add((name,tuple(version)))
    if any(not isinstance(n,str) or not n.strip() for n in native):
        raise Rejected("EMPTY_REFERENCE_NAME")
    return {"managed_count":len(managed),"native_count":len(native),
            "distinct_names":len(names),"distinct_identities":len(identities),
            "runtime_use":"NOT_VERIFIED"}
