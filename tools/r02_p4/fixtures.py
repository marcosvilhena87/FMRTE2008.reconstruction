"""Declarative fixture routing; not an executable runner."""
from .bounds import LIMIT, Rejected, span
from .identity import identify
from . import pe, clr, dependencies

def inspect_case(case, origin):
    if origin != "INDEPENDENTLY_AUTHORED_SYNTHETIC":
        raise Rejected("UNAPPROVED_INPUT_ORIGIN")
    m = case["input"]
    family = case["id"].rsplit("-",1)[0]
    if family == "SYN-ID":
        h = m["bytes"]
        if len(h) > LIMIT*2:
            raise Rejected("FIXTURE_SIZE_LIMIT")
        return identify(bytes.fromhex(h),m.get("declared_size"),m.get("declared_sha256"))
    if family == "SYN-PE":
        return pe.inspect_model(m)
    if family == "SYN-CLR":
        return clr.inspect_model(m)
    if family == "SYN-DEP":
        return dependencies.inspect_model(m)
    if family == "SYN-NEG":
        if m.get("encoding") == "hex":
            return pe.inspect_header(bytes.fromhex(m["bytes"]))
        if m.get("layout") == "RANGE_MODEL":
            span(m["file_size"],m["offset"],m["length"])
            return {"range":"VALID"}
        if m.get("declared_origin") == "UNKNOWN":
            raise Rejected("UNAPPROVED_INPUT_ORIGIN")
        if m.get("declared_size",0) > LIMIT:
            raise Rejected("FIXTURE_SIZE_LIMIT")
    raise Rejected("UNSUPPORTED_CASE")
