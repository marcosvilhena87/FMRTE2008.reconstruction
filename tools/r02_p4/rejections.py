"""Adapter contract for predictable rejection records; no runner."""
from .bounds import Rejected

def observe(function,*args):
    try:
        return {"outcome":"ACCEPT","observed":function(*args)}
    except Rejected as exc:
        return {"outcome":"REJECT","reason":str(exc)}
    except (KeyError,TypeError,IndexError,UnicodeError,OverflowError,ValueError) as exc:
        # Unexpected exceptions are not evidence of an expected rejection.
        return {"outcome":"ERROR","reason":"UNEXPECTED_INPUT_OR_IMPLEMENTATION_ERROR",
                "exception_type":type(exc).__name__}
