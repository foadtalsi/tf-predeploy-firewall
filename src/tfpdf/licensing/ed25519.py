"""Verify an Ed25519 signature (RFC 8032) with the standard library only.

The scanner has no dependency beyond PyYAML, which is what lets it install on a machine without
internet access. Verifying a signed rule pack must not change that, so this module carries the
verification half of Ed25519 as RFC 8032 section 6 describes it. It never signs and holds no
secret: signing happens in the hosted service.

It is slow next to a C library (a few milliseconds per signature) and is called once per pack
file. The tests check it against the RFC test vectors and against the `cryptography` package.
"""

from __future__ import annotations

import hashlib

#: The field prime 2^255 - 19.
_FIELD_PRIME = 2**255 - 19
#: The order of the base point.
_GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493
#: The curve constant d = -121665 / 121666.
_CURVE_D = -121665 * pow(121666, _FIELD_PRIME - 2, _FIELD_PRIME) % _FIELD_PRIME
#: A square root of -1 in the field.
_SQUARE_ROOT_OF_MINUS_ONE = pow(2, (_FIELD_PRIME - 1) // 4, _FIELD_PRIME)

#: A point in extended coordinates (X, Y, Z, T), with x = X/Z, y = Y/Z and x*y = T/Z.
Point = tuple[int, int, int, int]

PUBLIC_KEY_LENGTH = 32
SIGNATURE_LENGTH = 64


def _inverse(value: int) -> int:
    return pow(value, _FIELD_PRIME - 2, _FIELD_PRIME)


def _add(first: Point, second: Point) -> Point:
    """Add two points (RFC 8032, section 5.1.4)."""
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    p = _FIELD_PRIME
    a = (y1 - x1) * (y2 - x2) % p
    b = (y1 + x1) * (y2 + x2) % p
    c = t1 * 2 * _CURVE_D * t2 % p
    d = z1 * 2 * z2 % p
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def _multiply(scalar: int, point: Point) -> Point:
    """Multiply a point by a scalar, by double-and-add. Verification handles public data only,
    so the timing of this loop reveals nothing secret."""
    result: Point = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _equal(first: Point, second: Point) -> bool:
    x1, y1, z1, _ = first
    x2, y2, z2, _ = second
    p = _FIELD_PRIME
    return (x1 * z2 - x2 * z1) % p == 0 and (y1 * z2 - y2 * z1) % p == 0


def _recover_x(y: int, sign: int) -> int | None:
    """Return the x coordinate for `y` with the given sign bit, or None if there is none."""
    p = _FIELD_PRIME
    if y >= p:
        return None
    x_squared = (y * y - 1) * _inverse(_CURVE_D * y * y + 1) % p
    if x_squared == 0:
        return None if sign else 0
    x = pow(x_squared, (p + 3) // 8, p)
    if (x * x - x_squared) % p != 0:
        x = x * _SQUARE_ROOT_OF_MINUS_ONE % p
    if (x * x - x_squared) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def _decompress(encoded: bytes) -> Point | None:
    """Decode a 32-byte point, or return None when it is not on the curve."""
    if len(encoded) != 32:
        return None
    y = int.from_bytes(encoded, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _FIELD_PRIME)


_BASE_Y = 4 * _inverse(5) % _FIELD_PRIME
_RECOVERED_BASE_X = _recover_x(_BASE_Y, 0)
if _RECOVERED_BASE_X is None:  # pragma: no cover - a constant of the curve
    raise RuntimeError("the Ed25519 base point is not on the curve")
_BASE_X: int = _RECOVERED_BASE_X
_BASE_POINT: Point = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _FIELD_PRIME)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True when `signature` is a valid Ed25519 signature of `message` by `public_key`.

    Any malformed input (wrong length, a point off the curve, a non-canonical scalar) is a
    plain False, never an exception: the caller only needs to know whether to trust the data.
    """
    if len(public_key) != PUBLIC_KEY_LENGTH or len(signature) != SIGNATURE_LENGTH:
        return False
    public_point = _decompress(public_key)
    if public_point is None:
        return False
    encoded_r = signature[:32]
    r_point = _decompress(encoded_r)
    if r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _GROUP_ORDER:
        return False
    digest = hashlib.sha512(encoded_r + public_key + message).digest()
    h = int.from_bytes(digest, "little") % _GROUP_ORDER
    return _equal(_multiply(s, _BASE_POINT), _add(r_point, _multiply(h, public_point)))
