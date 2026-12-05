"""Pure bounded reads. No filesystem access."""
LIMIT = 1048576

class Rejected(ValueError):
    pass

def uint(value):
    if type(value) is not int or value < 0:
        raise Rejected("INVALID_UNSIGNED_INTEGER")
    return value

def span(total, offset, length):
    total, offset, length = map(uint, (total, offset, length))
    if offset > total or length > total - offset:
        raise Rejected("RANGE_OUT_OF_BOUNDS")
    return offset, offset + length

def read(data, offset, length):
    a, b = span(len(data), offset, length)
    return data[a:b]

def le(data, offset, length):
    return int.from_bytes(read(data, offset, length), "little")
