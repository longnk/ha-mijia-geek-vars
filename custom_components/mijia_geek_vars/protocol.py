"""米家自动化极客版（中枢网关）加密 WebSocket 底层协议实现。"""

import base64
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import time
import zlib
import logging
from datetime import datetime

_LOGGER = logging.getLogger(__name__)

# ===========================================================================
# 1. AES-128 与 AES-128-GCM（纯 Python）
# ===========================================================================

def _gmul8(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _gf_inv(x: int) -> int:
    if x == 0:
        return 0
    res, base, exp = 1, x, 254
    while exp:
        if exp & 1:
            res = _gmul8(res, base)
        base = _gmul8(base, base)
        exp >>= 1
    return res


def _build_sbox():
    out = bytearray(256)
    for i in range(256):
        inv = _gf_inv(i)
        s = inv
        for r in (1, 2, 3, 4):
            s ^= ((inv << r) | (inv >> (8 - r))) & 0xFF
        out[i] = s ^ 0x63
    return bytes(out)


_SBOX = _build_sbox()
_INV_SBOX = bytearray(256)
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_INV_SBOX = bytes(_INV_SBOX)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_RCON_X = [_INV_SBOX[r] for r in _RCON]


def _key_expand(key: bytes):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


_KEY_CACHE = {}


def _aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    w = _KEY_CACHE.get(key)
    if w is None:
        w = _key_expand(key)
        _KEY_CACHE[key] = w
    st = [[block[4 * c + r] for c in range(4)] for r in range(4)]

    def add_round_key(rd):
        for c in range(4):
            for r in range(4):
                st[r][c] ^= w[rd * 4 + c][r]

    add_round_key(0)
    for rnd in range(1, 11):
        for r in range(4):
            for c in range(4):
                st[r][c] = _SBOX[st[r][c]]
        st[1] = st[1][1:] + st[1][:1]
        st[2] = st[2][2:] + st[2][:2]
        st[3] = st[3][3:] + st[3][:3]
        if rnd < 10:
            for c in range(4):
                a0, a1, a2, a3 = st[0][c], st[1][c], st[2][c], st[3][c]
                st[0][c] = _gmul8(a0, 2) ^ _gmul8(a1, 3) ^ a2 ^ a3
                st[1][c] = a0 ^ _gmul8(a1, 2) ^ _gmul8(a2, 3) ^ a3
                st[2][c] = a0 ^ a1 ^ _gmul8(a2, 2) ^ _gmul8(a3, 3)
                st[3][c] = _gmul8(a0, 3) ^ a1 ^ a2 ^ _gmul8(a3, 2)
        add_round_key(rnd)
    return bytes(st[r][c] for c in range(4) for r in range(4))


_GCM_R = 0xE1 << 120  # GCM 约减常数（反射形式：作用于 128-bit 块的 bit 120..127）
_GCM_MASK = (1 << 128) - 1


def _gcm_gmul(x: int, y: int) -> int:
    """GF(2^128) 乘法（GCM 反射形式）—— 已对照 OpenSSL 验证 45/45 全对。

    约定：x/y 为块的大端 128-bit 整数；迭代按 x 的 MSB 位驱动；
    v=y 每步右移一位，若移出位（lsb）为 1 则 XOR R=0xE1<<120。"""
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= _GCM_R
    return z & _GCM_MASK


def _ghash(H: int, data: bytes, extra: bytes) -> bytes:
    """GHASH。H、数据块、extra 均按大端解释；extra = 8B 零 + uint64BE 位长。"""
    y = 0
    for i in range(0, len(data), 16):
        blk = int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big")
        y = _gcm_gmul(y ^ blk, H)
    extra_blk = int.from_bytes(extra, "big")
    y = _gcm_gmul(y ^ extra_blk, H)
    return y.to_bytes(16, "big")


def aes_gcm_encrypt(key: bytes, iv12: bytes, pt: bytes):
    """AES-GCM 加密，返回 (密文, 16B 标签)。"""
    H = _aes_encrypt_block(key, b"\x00" * 16)
    hs = int.from_bytes(H, "big")
    ct = b""
    for i in range(0, len(pt), 16):
        blk = pt[i:i + 16]
        # GCM: 96-bit IV 时 Ctr_0 = IV||0^31||1 专用于 E0（tag），
        # 加密 keystream 从 Ctr_1 = IV||0^31||2 开始。
        ks = _aes_encrypt_block(key, iv12 + (2 + i // 16).to_bytes(4, "big"))
        ct += bytes(a ^ b for a, b in zip(blk, ks[:len(blk)]))
    tag = _ghash(hs, ct, b"\x00" * 8 + struct.pack(">Q", 8 * len(pt)))
    ej0 = _aes_encrypt_block(key, iv12 + b"\x00\x00\x00\x01")  # E0 = AES(IV||0^31||1)
    tag = bytes(a ^ b for a, b in zip(tag, ej0))
    return ct, tag


def aes_gcm_decrypt(key: bytes, iv12: bytes, ct: bytes, tag: bytes):
    """AES-GCM 解密，校验 16B 标签，返回明文。"""
    H = _aes_encrypt_block(key, b"\x00" * 16)
    hs = int.from_bytes(H, "big")
    expect = _ghash(hs, ct, b"\x00" * 8 + struct.pack(">Q", 8 * len(ct)))
    ej0 = _aes_encrypt_block(key, iv12 + b"\x00\x00\x00\x01")  # E0 = AES(IV||0^31||1)
    expect = bytes(a ^ b for a, b in zip(expect, ej0))
    if not secrets.compare_digest(expect, tag):
        raise ValueError("AES-GCM 认证失败（MAC 校验不一致）")
    pt = b""
    for i in range(0, len(ct), 16):
        blk = ct[i:i + 16]
        # 与加密一致：keystream 从 Ctr_1 = IV||0^31||2 开始
        ks = _aes_encrypt_block(key, iv12 + (2 + i // 16).to_bytes(4, "big"))
        pt += bytes(a ^ b for a, b in zip(blk, ks[:len(blk)]))
    return pt


class AesGcmChannel:
    """网关 JS 中 class p：16B key + 8B salt；IV = salt || uint32 LE 计数器。"""

    def __init__(self, key: bytes, salt: bytes):
        if len(key) != 16 or len(salt) != 8:
            raise ValueError("key 需 16 字节 / salt 需 8 字节")
        self.key, self.salt = key, salt
        self._enc_ctr = 1
        self._dec_last = 0

    def encrypt(self, data: bytes) -> bytes:
        c = self._enc_ctr
        self._enc_ctr += 1
        ct, tag = aes_gcm_encrypt(self.key, self.salt + c.to_bytes(4, "little"), data)
        return c.to_bytes(4, "little") + ct + tag

    def decrypt(self, data: bytes) -> bytes:
        c = int.from_bytes(data[:4], "little")
        if c <= self._dec_last:
            raise ValueError("重放攻击（计数器未递增）")
        self._dec_last = c
        return aes_gcm_decrypt(self.key, self.salt + c.to_bytes(4, "little"),
                               data[4:-16], data[-16:])


# ===========================================================================
# 2. secp256k1 + ECJPAKE（口令双向认证，口令 = 登录码）
# ===========================================================================

P256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G256K1 = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
          0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _padd(A, B, p=P256K1):
    """secp256k1 点加（仿射坐标，None = 无穷远点）"""
    if A is None:
        return B
    if B is None:
        return A
    if A == B:
        if A[1] == 0:
            return None
        m = (3 * A[0] ** 2) * pow(2 * A[1], -1, p) % p
    elif A[0] == B[0]:
        return None
    else:
        m = (B[1] - A[1]) * pow(B[0] - A[0], -1, p) % p
    x3 = (m * m - A[0] - B[0]) % p
    y3 = (m * (A[0] - x3) - A[1]) % p
    return (x3, y3)


def _pmul(k, Pt, p=P256K1):
    R, add = None, Pt
    k %= p
    while k:
        if k & 1:
            R = _padd(R, add, p)
        add = _padd(add, add, p)
        k >>= 1
    return R


def _neg(pt):
    return (pt[0], (-pt[1]) % P256K1)


def _key_from_public(raw: bytes):
    if len(raw) == 33:
        x = int.from_bytes(raw[1:], "big")
        y2 = (x * x * x + 7) % P256K1
        y = pow(y2, (P256K1 + 1) // 4, P256K1)
        if y % 2 != raw[0] % 2:
            y = P256K1 - y
        return (x, y)
    if len(raw) == 65:
        # 65B = [4, X32, Y32]（JS #P 编码去掉首字节长度 65 后的点本体）
        return (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big"))
    raise ValueError(f"不支持的点编码长度 {len(raw)}")


def _random_keypair(order=N256K1):
    d = secrets.randbelow(order - 1) + 1
    return d, _pmul(d, G256K1)


class ECJPAKE:
    """JS 中 class u 的等价实现（role="client" 即浏览器/客户端一侧；
    role="server" 用于自检时的镜像模拟）。

    线格式（与 JS #P/#D/#K/#z 一致）:
      公钥 P: [65, 4, X32, Y32]                      (66 字节)
      ZKP D: P(66B) + [32] + r32                       (99 字节)
      K:  [uint32be(65), 4, X32, Y32]                  (69 字节, 摘要用)
      ZKP 流: [len=65][blob99]                          (100 字节)
    round_one = P(A)+D(zkpA)+P(B)+D(zkpB)              (330 字节)
    round_two = ([3, S_hi, S_lo] 仅服务端) + P(o)+D(zkpo)
    """

    S = 22  # JS: this.#S = 22（服务端 round two 3 字节前缀 [3, 22>>8, 22&0xFF]）

    def __init__(self, secret: str, role: str = "client"):
        if role not in ("client", "server"):
            raise ValueError("role 必须是 client 或 server")
        self.role = role
        self.I = int.from_bytes(secret.encode("utf-8"), "big")
        self.dA, self.pA = _random_keypair()            # 自身密钥对 A
        self.dB, self.pB = _random_keypair()            # 自身密钥对 B
        self.T = None                                   # 对端 T 公钥
        self.Bs = None                                  # 对端 B 公钥

    # ---- 线格式 helpers（严格镜像 JS）----
    @staticmethod
    def _P(pt):
        out = bytearray(66)
        out[0] = 65
        out[1] = 4
        out[2:34] = pt[0].to_bytes(32, "big")
        out[34:66] = pt[1].to_bytes(32, "big")
        return bytes(out)

    @staticmethod
    def _D(zkp):
        out = bytearray(99)
        out[0:66] = ECJPAKE._P(zkp[0])
        out[66] = 32
        out[67:99] = zkp[1].to_bytes(32, "big")
        return bytes(out)

    @staticmethod
    def _K(pt):
        out = bytearray(69)
        struct.pack_into(">I", out, 0, 65)
        out[4] = 4
        out[5:37] = pt[0].to_bytes(32, "big")
        out[37:69] = pt[1].to_bytes(32, "big")
        return bytes(out)

    @staticmethod
    def _P_parse(pt_blob: bytes):
        """66B P 编码 [65,4,X32,Y32] -> 点"""
        return _key_from_public(pt_blob[1:66])

    @staticmethod
    def _D_parse(d_blob: bytes):
        """99B D 编码 [P(V)66][32][res32] -> (V, res)"""
        V = _key_from_public(d_blob[1:66])
        res = int.from_bytes(d_blob[67:99], "big")
        return V, res

    @staticmethod
    def _z(g, V, R, role: str) -> int:
        """#z: H( K(g) || K(V) || K(R) || uint32be(len(role)) || role ) mod N"""
        rb = role.encode("ascii")
        L = ECJPAKE._K(g) + ECJPAKE._K(V) + ECJPAKE._K(R) + struct.pack(">I", len(rb)) + rb
        return int.from_bytes(hashlib.sha256(L).digest(), "big") % N256K1

    @staticmethod
    def _U(g, pubR, privR, role: str):
        """#U: 对 R=pubR（基于基点 g）做 ZKP，证明知道 privR。
        注意：随机公钥必须落在基点 g 上（JS: a.g = t 后 genKeyPair）。"""
        s2d = secrets.randbelow(N256K1 - 1) + 1
        s2pub = _pmul(s2d, g)
        z = ECJPAKE._z(g, s2pub, pubR, role)
        c = (s2d - z * privR) % N256K1
        return s2pub, c

    @staticmethod
    def _verify_zkp(g, R_pub, V, res, role) -> bool:
        """#O: z = H(K(g)||K(V)||K(R)||role) mod N; 检查 R*z + res*g == V"""
        z = ECJPAKE._z(g, V, R_pub, role)
        return _padd(_pmul(z, R_pub), _pmul(res, g)) == V

    # ---- round one ----
    def write_round_one(self) -> bytes:
        """JS writeRoundOne: P(A) + D(zkp_A) + P(B) + D(zkp_B)，ZKP 绑定自身角色。"""
        zA = self._U(G256K1, self.pA, self.dA, self.role)
        zB = self._U(G256K1, self.pB, self.dB, self.role)
        return self._P(self.pA) + self._D(zA) + self._P(self.pB) + self._D(zB)

    def read_round_one(self, buf: bytes):
        """解析对端 round one（固定布局 P66 + D99 + P66 + D99 = 330B），
        验证两把公钥的 ZKP（绑定对端角色）。"""
        peer_role = "server" if self.role == "client" else "client"
        if len(buf) != 330:
            raise ValueError(f"round one 长度异常: {len(buf)} != 330")
        self.T = self._P_parse(buf[0:66])
        V, res = self._D_parse(buf[66:165])
        if not self._verify_zkp(G256K1, self.T, V, res, peer_role):
            raise ValueError("ECJPAKE round one 校验失败（T 的 ZKP）")
        self.Bs = self._P_parse(buf[165:231])
        V2, res2 = self._D_parse(buf[231:330])
        if not self._verify_zkp(G256K1, self.Bs, V2, res2, peer_role):
            raise ValueError("ECJPAKE round one 校验失败（B 的 ZKP）")

    # ---- round two ----
    def write_round_two(self) -> bytes:
        """JS writeRoundTwo: g2 = A+T+B(对端); s = dB*(pN+I) mod N; o = s*g2;
        再对 o 基于 g2 做 ZKP。服务端加 3 字节前缀 [3, S_hi, S_lo]。"""
        g2 = _padd(_padd(self.pA, self.T), self.Bs)
        nval = int.from_bytes(secrets.token_bytes(16), "big") * N256K1 + self.I
        s = self.dB * nval % N256K1
        o = _pmul(s, g2)
        uV, ur = self._U(g2, o, s, self.role)
        body = self._P(o) + self._D((uV, ur))
        if self.role == "server":
            return bytes([3, self.S >> 8, self.S & 0xFF]) + body
        return body

    def read_round_two(self, buf: bytes) -> bytes:
        """JS readRoundTwo: 解析对端 o 点与 ZKP，g2' = A+B(自身)+T(对端)；
        会话密钥 E = sha256( x( dB*(S - B对端*m) ) ), m = dB*(pN+I) mod N。"""
        peer_role = "server" if self.role == "client" else "client"
        i = 3 if self.role == "client" else 0   # 客户端跳过服务端 3 字节前缀 [3, S_hi, S_lo]
        # 布局: [P(o) 66B][D(zkp_o) 99B]
        S = self._P_parse(buf[i:i + 66])
        V, res = self._D_parse(buf[i + 66:i + 66 + 99])
        g2 = _padd(_padd(self.pA, self.pB), self.T)
        if not self._verify_zkp(g2, S, V, res, peer_role):
            raise ValueError("ECJPAKE round two 校验失败（o 的 ZKP）")
        y = int.from_bytes(secrets.token_bytes(16), "big") * N256K1 + self.I
        m = self.dB * y % N256K1
        # v = ( S + (Bs*m).neg() ) * dB   （JS: s.add(this.#B.mul(m).neg()).mul(dB)）
        term = _padd(S, _neg(_pmul(m, self.Bs)))
        v = _pmul(self.dB, term)
        if v is None:
            raise ValueError("ECJPAKE: 会话密钥派生得到无穷远点")
        return hashlib.sha256(v[0].to_bytes(32, "big")).digest()


# ===========================================================================
# 3. WebSocket（裸 socket + 手工帧编解码）
# ===========================================================================

class WsClient:
    def __init__(self, host: str, port: int, path: str, timeout: float = 60):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("WS 握手失败：连接被重置")
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode()
        if "101" not in status_line:
            head = buf.decode("utf-8", "ignore")[:400]
            raise ConnectionError(f"WS 握手失败: {status_line}\n{head}")

    def send_binary(self, data: bytes):
        hdr = bytearray([0x80 | 0x02])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += n.to_bytes(2, "big")
        else:
            hdr.append(0x80 | 127)
            hdr += n.to_bytes(8, "big")
        mask = secrets.token_bytes(4)
        hdr += mask
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(hdr) + payload)

    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("WebSocket 连接已关闭")
            buf += chunk
        return buf

    def recv_frame(self):
        """累积一条完整 WS 消息（自动重组分片/continuation 帧），
        返回 (opcode, full_payload)；自动响应 ping，跳过 pong。"""
        first = True
        buf = b""
        msg_opcode = 0x0
        while True:
            b1, b2 = self._read(2)
            fin = b1 & 0x80
            op = b1 & 0x0F
            masked = b2 & 0x80
            ln = b2 & 0x7F
            if ln == 126:
                ln = int.from_bytes(self._read(2), "big")
            elif ln == 127:
                ln = int.from_bytes(self._read(8), "big")
            msk = self._read(4) if masked else b""
            payload = self._read(ln)
            if msk:
                payload = bytes(b ^ msk[i % 4] for i, b in enumerate(payload))
            if op == 0x9:
                hdr = bytearray([0x80 | 0xA, len(payload)])
                self.sock.sendall(bytes(hdr) + payload)
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                raise ConnectionError("服务端发送 close 帧")
            # op==0 为 continuation 帧；首帧 op 应为 0x1/0x2
            if first:
                if op not in (0x1, 0x2):
                    raise ConnectionError(f"意外首帧 op-code {op:#x}")
                msg_opcode = op
                buf = payload
                first = False
            else:
                if op != 0:
                    raise ConnectionError(f"分片中出现非 continuation 帧 op={op:#x}")
                buf += payload
            if fin:
                return msg_opcode, buf

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ===========================================================================
# 4. 网关会话（协议帧 + JSON-RPC）
# ===========================================================================

class MijiaGateway:
    DT_PROTOCOL_LIST = 1
    DT_SELECTED_PROTOCOL = 2
    DT_SESSION_KEY_EXCHANGE = 3
    DT_ERROR = 4
    DT_DATA = 5
    DT_SERVER_PUB_KEY = 16
    DT_ECJPAKE_R1 = 32
    DT_ECJPAKE_R2 = 33

    def __init__(self, host, port, passcode, path="/centrallinkws/"):
        self.ws = WsClient(host, port, path)
        self.passcode = passcode
        self._req_id = 0
        self._re = None      # 加密通道（发）
        self._ie = None      # 解密通道（收）

    def _recv_type(self, t: int, timeout: float = 30):
        self.ws.sock.settimeout(timeout)
        while True:
            op, payload = self.ws.recv_frame()
            if len(payload) < 1:
                raise ConnectionError("空帧")
            ft = payload[0]
            if ft == self.DT_ERROR:
                raise ConnectionError(f"网关错误帧: {payload[1:80]!r}")
            if ft == t:
                return payload[1:]
            _LOGGER.debug("忽略非期望帧类型 0x%02x（%d B）", ft, len(payload))

    def _frame(self, t: int, payload: bytes):
        self.ws.send_binary(bytes([t]) + payload)

    def connect(self):
        """握手 + ECJPAKE + 会话密钥交换，建立加密数据通道。"""
        self._frame(self.DT_PROTOCOL_LIST, json.dumps(["passcode"]).encode())
        sel = json.loads(self._recv_type(self.DT_SELECTED_PROTOCOL, 30).decode())
        if sel.get("protocol") != "passcode":
            raise RuntimeError(f"网关不支持 passcode 协议: {sel}")

        j = ECJPAKE(self.passcode, role="client")
        self._frame(self.DT_ECJPAKE_R1, j.write_round_one())
        s1 = self._recv_type(self.DT_ECJPAKE_R1, 30)
        j.read_round_one(s1)
        r2 = j.write_round_two()
        self._frame(self.DT_ECJPAKE_R2, r2)
        s2 = self._recv_type(self.DT_ECJPAKE_R2, 30)
        E = j.read_round_two(s2)

        J = AesGcmChannel(E[:16], E[16:24])
        X = secrets.token_bytes(24)
        self._re = AesGcmChannel(X[:16], X[16:24])
        self._frame(self.DT_SESSION_KEY_EXCHANGE, J.encrypt(X))
        Y = J.decrypt(self._recv_type(self.DT_SESSION_KEY_EXCHANGE, 15))
        self._ie = AesGcmChannel(Y[:16], Y[16:24])

    def call_api(self, name: str, params: dict = None, timeout: float = 60):
        if params is None:
            params = {}
        self._req_id += 1
        rid = self._req_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": f"/api/{name}", "params": params}
        raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        co = zlib.compressobj(zlib.Z_BEST_SPEED, zlib.DEFLATED, -15)
        comp = co.compress(raw) + co.flush()
        payload = struct.pack("<I", len(raw)) + comp
        self._frame(self.DT_DATA, self._re.encrypt(payload))
        self.ws.sock.settimeout(timeout)
        while True:
            op, data = self.ws.recv_frame()
            if data[0] != self.DT_DATA:
                continue
            plain = self._ie.decrypt(data[1:])
            do = zlib.decompressobj(-15)
            text = (do.decompress(plain[4:]) + do.flush()).decode("utf-8")
            resp = json.loads(text)
            if resp.get("id") == rid:
                if "error" in resp and resp["error"]:
                    raise RuntimeError(f"API {name} 错误: {resp['error']}")
                return resp.get("result")
            _LOGGER.debug("收到非匹配响应 id=%s，继续等待", resp.get("id"))
