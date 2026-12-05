"""Identity of in-memory synthetic bytes; no path handling."""
import hashlib
from .bounds import LIMIT, Rejected

def identify(data, declared_size=None, declared_sha256=None):
    if type(data) is not bytes:
        raise Rejected("BYTES_REQUIRED")
    if len(data) > LIMIT:
        raise Rejected("FIXTURE_SIZE_LIMIT")
    if declared_size is not None and (type(declared_size) is not int or declared_size != len(data)):
        raise Rejected("SIZE_MISMATCH")
    digest = hashlib.sha256(data).hexdigest()
    if declared_sha256 is not None and digest != declared_sha256:
        raise Rejected("HASH_MISMATCH")
    framed = b"blob " + str(len(data)).encode("ascii") + b"\x00" + data
    return {"size": len(data), "sha256": digest,
            "git_blob_sha1": hashlib.sha1(framed).hexdigest()}
