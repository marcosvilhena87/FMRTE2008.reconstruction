"""Adapter contract for predictable rejection records; no runner."""
from .bounds import Rejected

def observe(function,*args):
    try:
        return {"outcome":"ACCEPT","observed":function(*args)}
    except Rejected as exc:
        return {"outcome":"REJECT","reason":str(exc)}
    except (KeyError,TypeError,IndexError,UnicodeError,OverflowError,ValueError) as exc:
        return {"outcome":"REJECT","reason":"MALFORMED_INPUT",
                "exception_type":type(exc).__name__}
