"""Ed25519 签名（纯 Python，无第三方依赖）。

为什么客户端要用非对称签名：HMAC 的"签名密钥"必须放在客户端里，逆向 exe 就能
拿到密钥伪造激活码。Ed25519 只需在客户端放**公钥**，私钥只留在我们生成激活码的
机器上（`tools/license_private.key`），逆向也伪造不了。

实现按 RFC 8032 的参考算法（Bernstein 的 ed25519.py 结构）写成，速度不是重点
——一次激活只验一次签名，几十毫秒完全可以接受。已用 RFC 8032 第 7 节测试向量校验。

对外只有四个函数：
    public_key(seed32) -> 32 字节公钥
    sign(message, seed32, public32) -> 64 字节签名
    verify(signature, message, public32) -> bool
    seed_to_hex / hex_to_seed 辅助
"""
from __future__ import annotations

import hashlib

Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, Q - 2, Q) % Q
I = pow(2, (Q - 1) // 4, Q)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _inv(x: int) -> int:
    return pow(x, Q - 2, Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(D * y * y + 1) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * I) % Q
    if x % 2 != 0:
        x = Q - x
    return x


_BY = 4 * _inv(5) % Q
_BX = _xrecover(_BY)
_B = (_BX % Q, _BY % Q)


def _edwards(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    k = D * x1 * x2 * y1 * y2 % Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + k) % Q
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - k) % Q
    return x3, y3


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encode_point(p: tuple[int, int]) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(data: bytes) -> tuple[int, int]:
    if len(data) != 32:
        raise ValueError("公钥/签名点长度不对")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != (data[31] >> 7):
        x = Q - x
    p = (x, y)
    # 拒绝不在曲线上的点
    if (-x * x + y * y - 1 - D * x * x * y * y) % Q != 0:
        raise ValueError("点不在曲线上")
    return p


def _encode_int(n: int) -> bytes:
    return n.to_bytes(32, "little")


def _decode_int(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _hint(data: bytes) -> int:
    h = _sha512(data)
    return sum(2**i * _bit(h, i) for i in range(512))


def _secret_scalar(seed: bytes) -> int:
    h = _sha512(seed)
    return 2**254 + sum(2**i * _bit(h, i) for i in range(3, 254))


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("种子必须是 32 字节")
    return _encode_point(_scalarmult(_B, _secret_scalar(seed)))


def sign(message: bytes, seed: bytes, public: bytes) -> bytes:
    if len(seed) != 32 or len(public) != 32:
        raise ValueError("密钥长度不对")
    h = _sha512(seed)
    a = _secret_scalar(seed)
    r = _hint(h[32:64] + message)
    r_point = _scalarmult(_B, r)
    s = (r + _hint(_encode_point(r_point) + public + message) * a) % L
    return _encode_point(r_point) + _encode_int(s)


def verify(signature: bytes, message: bytes, public: bytes) -> bool:
    """校验失败一律返回 False，不抛异常（调用方不需要 try/except）。"""
    try:
        if len(signature) != 64 or len(public) != 32:
            return False
        r_point = _decode_point(signature[:32])
        s = _decode_int(signature[32:])
        if s >= L:
            return False
        h = _hint(signature[:32] + public + message)
        left = _scalarmult(_B, s)
        right = _edwards(r_point, _scalarmult(_decode_point(public), h))
        return left == right
    except (ValueError, OverflowError):
        return False
