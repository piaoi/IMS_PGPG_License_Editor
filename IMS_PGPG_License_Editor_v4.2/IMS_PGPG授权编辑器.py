#!/usr/bin/env python3
"""Offline licence/certificate builder compatible with the analysed PGFA Java code.

Only Python's standard library is required.  The target Java implementation fixes
RSA blocks at 128/117 bytes, so this tool intentionally uses 1024-bit RSA keys.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


TOOL_VERSION = "4.2.0-full-fields-java8"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
RSA_BITS = 1024
RSA_BYTES = RSA_BITS // 8
MAX_PRIVATE_ENCRYPT_BLOCK = RSA_BYTES - 11
RSA_PUBLIC_EXPONENT = 65537

GUARD_CERT_NAME = "pangus.cer"
LICENSE_CERT_NAME = "pangus-license-v2.cer"
IMS_PROPERTIES_NAME = "ims.properties"

RSA_ALGORITHM_IDENTIFIER = bytes.fromhex(
    "300d06092a864886f70d0101010500"
)
MD5_DIGEST_INFO_PREFIX = bytes.fromhex(
    "3020300c06082a864886f70d020505000410"
)

PRODUCT_CODE_MAP: Dict[str, str] = {
    "hcm": "SYSTEM_IMS_HCM",
    "cloud label": "SYSTEM_IMS_CL",
    "mes-smt": "SYSTEM_IMS_MES_SMT",
    "qcs": "SYSTEM_IMS_QCS",
    "iot": "SYSTEM_IMS_IOT",
    "spc": "SYSTEM_IMS_SPC",
    "ssop": "SYSTEM_IMS_SSOP",
    "andon": "SYSTEM_IMS_ANDON",
    "eam": "SYSTEM_IMS_EAM",
    "capa": "SYSTEM_IMS_CAPA",
    "sup": "SYSTEM_IMS_SUP",
    "mes": "SYSTEM_IMS_MES",
    "wms": "SYSTEM_IMS_WMS",
    "fastbi": "SYSTEM_IMS_BI",
    "report": "SYSTEM_IMS_REPORT",
}

CORE_PRODUCT_CODES = (
    "SYSTEM_IMS_EM",
    "SYSTEM_IMS_QMS",
    "SYSTEM_IMS_AD",
    "SYSTEM_IMS_SYSM",
    "SYSTEM_IMS_BS_V5",
    "SYSTEM_IMS_BS",
    "SYSTEM_IMS_ERP",
    "SYSTEM_IMS_CUST",
    "SYSTEM_IMS_CUST2",
    "SYSTEM_IMS_QUERY",
    "SYSTEM_IMS_PORTAL",
)

# The original business code consumes the same ProductLicenseDto.clientNum field
# with different meanings for different products.  Keep the source field name in
# the UI and add the business meaning so WMS warehouse count cannot be mistaken
# for MES line count or a generic client count.
CLIENT_NUM_ROLES: Dict[str, str] = {
    "SYSTEM_IMS_MES": "产线数",
    "SYSTEM_IMS_MES_SMT": "SMT产线数",
    "SYSTEM_IMS_PMS": "产线数",
    "SYSTEM_IMS_WMS": "仓库数",
    "SYSTEM_IMS_SSOP": "客户端数",
    "SYSTEM_IMS_IOT": "设备/客户端数",
}

KEY_QUANTITY_PRODUCT_CODES = (
    "SYSTEM_IMS_MES",
    "SYSTEM_IMS_MES_SMT",
    "SYSTEM_IMS_WMS",
    "SYSTEM_IMS_SSOP",
    "SYSTEM_IMS_IOT",
)

KEY_QUANTITY_LABELS: Dict[str, str] = {
    "SYSTEM_IMS_MES": "MES产线数",
    "SYSTEM_IMS_MES_SMT": "SMT产线数",
    "SYSTEM_IMS_WMS": "WMS仓库数",
    "SYSTEM_IMS_SSOP": "SSOP客户端数",
    "SYSTEM_IMS_IOT": "IOT设备/客户端数",
}

PLACEHOLDER_LICENSOR_NAMES = {
    "",
    "请填写 ims.properties 中的 licensor.name",
    "REPLACE_WITH_LICENSOR_NAME",
}


class ToolError(Exception):
    pass


def json_text(value: Any, pretty: bool = False) -> str:
    if pretty:
        return json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    compact = re.sub(r"\s+", "", text)
    try:
        return base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise ToolError("Base64 数据无效") from exc


def parse_datetime(value: str, field: str) -> dt.datetime:
    try:
        return dt.datetime.strptime(value, DATE_FORMAT)
    except ValueError as exc:
        raise ToolError(f"{field} 必须使用格式 {DATE_FORMAT}: {value!r}") from exc


def now_text() -> str:
    return dt.datetime.now().strftime(DATE_FORMAT)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("negative DER length")
    if length < 128:
        return bytes((length,))
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(raw),)) + raw


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes((tag,)) + der_length(len(content)) + content


def der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("only non-negative DER integers are supported")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def der_sequence(*items: bytes) -> bytes:
    return der_tlv(0x30, b"".join(items))


def public_key_der(key: Dict[str, int]) -> bytes:
    rsa_public = der_sequence(der_integer(key["n"]), der_integer(key["e"]))
    return der_sequence(
        RSA_ALGORITHM_IDENTIFIER,
        der_tlv(0x03, b"\x00" + rsa_public),
    )


def private_key_der(key: Dict[str, int]) -> bytes:
    rsa_private = der_sequence(
        der_integer(0),
        der_integer(key["n"]),
        der_integer(key["e"]),
        der_integer(key["d"]),
        der_integer(key["p"]),
        der_integer(key["q"]),
        der_integer(key["dp"]),
        der_integer(key["dq"]),
        der_integer(key["qinv"]),
    )
    return der_sequence(
        der_integer(0),
        RSA_ALGORITHM_IDENTIFIER,
        der_tlv(0x04, rsa_private),
    )


class DerReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read(self, expected_tag: Optional[int] = None) -> Tuple[int, bytes]:
        if self.pos >= len(self.data):
            raise ToolError("DER 数据提前结束")
        tag = self.data[self.pos]
        self.pos += 1
        if self.pos >= len(self.data):
            raise ToolError("DER 长度字段缺失")
        first = self.data[self.pos]
        self.pos += 1
        if first & 0x80:
            count = first & 0x7F
            if count == 0 or count > 4 or self.pos + count > len(self.data):
                raise ToolError("DER 长度字段无效")
            length = int.from_bytes(self.data[self.pos:self.pos + count], "big")
            self.pos += count
        else:
            length = first
        end = self.pos + length
        if end > len(self.data):
            raise ToolError("DER 内容长度超出文件")
        content = self.data[self.pos:end]
        self.pos = end
        if expected_tag is not None and tag != expected_tag:
            raise ToolError(
                f"DER 标签不匹配，期望 0x{expected_tag:02x}，实际 0x{tag:02x}"
            )
        return tag, content

    def ensure_end(self) -> None:
        if self.pos != len(self.data):
            raise ToolError("DER 数据末尾存在多余内容")


def der_positive_integer(content: bytes) -> int:
    if not content:
        raise ToolError("空 DER INTEGER")
    if content[0] & 0x80:
        raise ToolError("不支持负 DER INTEGER")
    return int.from_bytes(content, "big")


def parse_public_key_der(data: bytes) -> Dict[str, int]:
    root = DerReader(data)
    _, outer_bytes = root.read(0x30)
    root.ensure_end()
    outer = DerReader(outer_bytes)
    outer.read(0x30)
    _, bit_string = outer.read(0x03)
    outer.ensure_end()
    if not bit_string or bit_string[0] != 0:
        raise ToolError("公钥 BIT STRING 无效")
    rsa_wrapper = DerReader(bit_string[1:])
    _, rsa_bytes = rsa_wrapper.read(0x30)
    rsa_wrapper.ensure_end()
    rsa = DerReader(rsa_bytes)
    _, n_bytes = rsa.read(0x02)
    _, e_bytes = rsa.read(0x02)
    rsa.ensure_end()
    key = {"n": der_positive_integer(n_bytes), "e": der_positive_integer(e_bytes)}
    if key["n"].bit_length() != RSA_BITS:
        raise ToolError(
            f"公钥为 {key['n'].bit_length()} 位；目标 Java 代码只兼容 {RSA_BITS} 位 RSA"
        )
    return key


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_r, old_s, old_t


def modular_inverse(value: int, modulus: int) -> int:
    gcd, x, _ = extended_gcd(value, modulus)
    if gcd != 1:
        raise ValueError("modular inverse does not exist")
    return x % modulus


SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
    59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109,
    113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179,
    181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241,
    251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311,
)


def is_probable_prime(candidate: int, rounds: int = 32) -> bool:
    if candidate < 2:
        return False
    for prime in SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False
    d = candidate - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = pow(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1
        if math.gcd(candidate - 1, RSA_PUBLIC_EXPONENT) != 1:
            continue
        if is_probable_prime(candidate):
            return candidate


def generate_rsa_key() -> Dict[str, int]:
    half = RSA_BITS // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        n = p * q
        if n.bit_length() != RSA_BITS:
            continue
        lambda_n = math.lcm(p - 1, q - 1)
        if math.gcd(RSA_PUBLIC_EXPONENT, lambda_n) != 1:
            continue
        d = modular_inverse(RSA_PUBLIC_EXPONENT, lambda_n)
        return {
            "n": n,
            "e": RSA_PUBLIC_EXPONENT,
            "d": d,
            "p": p,
            "q": q,
            "dp": d % (p - 1),
            "dq": d % (q - 1),
            "qinv": modular_inverse(q, p),
        }


def pkcs1_type1_pad(payload: bytes, block_size: int = RSA_BYTES) -> bytes:
    if len(payload) > block_size - 11:
        raise ToolError("RSA 明文块过长")
    padding_length = block_size - len(payload) - 3
    return b"\x00\x01" + (b"\xff" * padding_length) + b"\x00" + payload


def pkcs1_type1_unpad(encoded: bytes) -> bytes:
    if len(encoded) != RSA_BYTES or not encoded.startswith(b"\x00\x01"):
        raise ToolError("RSA PKCS#1 v1.5 块头无效")
    separator = encoded.find(b"\x00", 2)
    if separator < 10:
        raise ToolError("RSA PKCS#1 v1.5 填充过短")
    if any(value != 0xFF for value in encoded[2:separator]):
        raise ToolError("RSA PKCS#1 v1.5 填充字节无效")
    return encoded[separator + 1:]


def private_encrypt_bytes(payload: bytes, key: Dict[str, int]) -> bytes:
    result = bytearray()
    for offset in range(0, len(payload), MAX_PRIVATE_ENCRYPT_BLOCK):
        chunk = payload[offset:offset + MAX_PRIVATE_ENCRYPT_BLOCK]
        encoded = pkcs1_type1_pad(chunk)
        value = pow(int.from_bytes(encoded, "big"), key["d"], key["n"])
        result.extend(value.to_bytes(RSA_BYTES, "big"))
    return bytes(result)


def private_encrypt_text(text: str, key: Dict[str, int], encoding: str) -> str:
    if not text:
        raise ToolError("不能加密空字符串")
    return b64encode(private_encrypt_bytes(text.encode(encoding), key))


def public_decrypt_bytes(ciphertext: bytes, key: Dict[str, int]) -> bytes:
    if not ciphertext or len(ciphertext) % RSA_BYTES != 0:
        raise ToolError("RSA 密文长度不是 128 字节的整数倍")
    result = bytearray()
    for offset in range(0, len(ciphertext), RSA_BYTES):
        chunk = ciphertext[offset:offset + RSA_BYTES]
        value = pow(int.from_bytes(chunk, "big"), key["e"], key["n"])
        encoded = value.to_bytes(RSA_BYTES, "big")
        result.extend(pkcs1_type1_unpad(encoded))
    return bytes(result)


def public_decrypt_text(ciphertext_b64: str, key: Dict[str, int], encoding: str) -> str:
    raw = public_decrypt_bytes(b64decode(ciphertext_b64), key)
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError as exc:
        raise ToolError(f"RSA 明文无法按 {encoding} 解码") from exc


def md5withrsa_sign(text: str, key: Dict[str, int], encoding: str) -> str:
    digest_info = MD5_DIGEST_INFO_PREFIX + hashlib.md5(text.encode(encoding)).digest()
    encoded = pkcs1_type1_pad(digest_info)
    signature = pow(int.from_bytes(encoded, "big"), key["d"], key["n"])
    return b64encode(signature.to_bytes(RSA_BYTES, "big"))


def md5withrsa_verify(
    text: str,
    public_key: Dict[str, int],
    signature_b64: str,
    encoding: str,
) -> bool:
    try:
        signature = b64decode(signature_b64)
        if len(signature) != RSA_BYTES:
            return False
        decoded = pow(
            int.from_bytes(signature, "big"),
            public_key["e"],
            public_key["n"],
        ).to_bytes(RSA_BYTES, "big")
        payload = pkcs1_type1_unpad(decoded)
    except ToolError:
        return False
    expected = MD5_DIGEST_INFO_PREFIX + hashlib.md5(text.encode(encoding)).digest()
    return secrets.compare_digest(payload, expected)


def key_to_serializable(key: Dict[str, int]) -> Dict[str, str]:
    return {name: format(value, "x") for name, value in key.items()}


def key_from_serializable(value: Dict[str, Any], label: str) -> Dict[str, int]:
    required = ("n", "e", "d", "p", "q", "dp", "dq", "qinv")
    result: Dict[str, int] = {}
    for name in required:
        raw = value.get(name)
        if not isinstance(raw, str) or not re.fullmatch(r"[0-9a-fA-F]+", raw):
            raise ToolError(f"{label}.{name} 不是十六进制整数")
        result[name] = int(raw, 16)
    validate_private_key(result, label)
    return result


def validate_private_key(key: Dict[str, int], label: str) -> None:
    if key["n"].bit_length() != RSA_BITS:
        raise ToolError(f"{label} 必须是 {RSA_BITS} 位 RSA 密钥")
    if key["e"] != RSA_PUBLIC_EXPONENT:
        raise ToolError(f"{label} 公钥指数必须为 {RSA_PUBLIC_EXPONENT}")
    if key["p"] * key["q"] != key["n"]:
        raise ToolError(f"{label} 的 p、q 与 n 不匹配")
    test_value = 42
    if pow(pow(test_value, key["d"], key["n"]), key["e"], key["n"]) != test_value:
        raise ToolError(f"{label} 私钥自检失败")


def save_key_bundle(
    path: Path,
    root_key: Dict[str, int],
    client_key: Dict[str, int],
    licensor_name: Optional[str] = None,
) -> None:
    bundle = {
        "format": "MES-LICENSE-ISSUER-KEYS-1",
        "createdAt": now_text(),
        "compatibility": {
            "rsaBits": RSA_BITS,
            "signature": "MD5withRSA",
            "javaCipher": "RSA/ECB/PKCS1Padding private-encrypt/public-decrypt",
        },
        "root": key_to_serializable(root_key),
        "client": key_to_serializable(client_key),
    }
    if licensor_name:
        bundle["licensorName"] = licensor_name
    write_text(path, json_text(bundle, pretty=True), "utf-8", private=True)


def load_key_bundle(path: Path) -> Tuple[Dict[str, int], Dict[str, int]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ToolError(f"无法读取密钥包: {path}") from exc
    if value.get("format") != "MES-LICENSE-ISSUER-KEYS-1":
        raise ToolError("密钥包格式不受支持")
    return (
        key_from_serializable(value.get("root", {}), "root"),
        key_from_serializable(value.get("client", {}), "client"),
    )


def public_key_part(key: Dict[str, int]) -> Dict[str, int]:
    return {"n": key["n"], "e": key["e"]}


def public_keys_equal(left: Dict[str, int], right: Dict[str, int]) -> bool:
    return left.get("n") == right.get("n") and left.get("e") == right.get("e")


def public_key_fingerprint(key: Dict[str, int]) -> str:
    digest = hashlib.sha256(public_key_der(key)).hexdigest().upper()
    return ":".join(digest[index:index + 2] for index in range(0, 16, 2))


def parse_private_key_der(data: bytes) -> Dict[str, int]:
    """Parse the 1024-bit PKCS#8 or PKCS#1 RSA private keys used by this tool."""
    root = DerReader(data)
    _, outer_bytes = root.read(0x30)
    root.ensure_end()
    outer = DerReader(outer_bytes)
    _, version_bytes = outer.read(0x02)
    der_positive_integer(version_bytes)
    second_tag, second_content = outer.read()

    if second_tag == 0x30:
        # PKCS#8: version, AlgorithmIdentifier, OCTET STRING(PKCS#1)
        _, private_octets = outer.read(0x04)
        outer.ensure_end()
        return parse_private_key_der(private_octets)

    if second_tag != 0x02:
        raise ToolError("私钥既不是 PKCS#8，也不是 PKCS#1 RSA 格式")

    names = ("n", "e", "d", "p", "q", "dp", "dq", "qinv")
    values = [der_positive_integer(second_content)]
    for _name in names[1:]:
        _, integer_bytes = outer.read(0x02)
        values.append(der_positive_integer(integer_bytes))
    outer.ensure_end()
    key = dict(zip(names, values))
    validate_private_key(key, "privateKey")
    return key


def load_private_key_file(path: Path) -> Dict[str, int]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ToolError(f"无法读取私钥文件: {path}") from exc
    if raw.startswith(b"\x30"):
        return parse_private_key_der(raw)
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ToolError(
            "私钥不是可识别的 PKCS#8/PKCS#1 文件；JKS 或已转码损坏的 key 不能直接使用"
        ) from exc
    pem_match = re.search(
        r"-----BEGIN (?:RSA )?PRIVATE KEY-----(.*?)-----END (?:RSA )?PRIVATE KEY-----",
        text,
        flags=re.DOTALL,
    )
    encoded = pem_match.group(1) if pem_match else text
    return parse_private_key_der(b64decode(encoded))


def load_issuer_material(
    path: Path,
) -> Tuple[Dict[str, int], Optional[Dict[str, int]], Optional[str]]:
    """Load issuer_keys.json or a root private key with an optional client.key companion."""
    if path.suffix.lower() == ".json":
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ToolError(f"无法读取密钥包: {path}") from exc
        root_key, client_key = load_key_bundle(path)
        licensor_name = str(value.get("licensorName", "")).strip() or None
        return root_key, client_key, licensor_name

    root_key = load_private_key_file(path)
    client_path = path.with_name("client.key")
    client_key = load_private_key_file(client_path) if client_path.is_file() else None
    return root_key, client_key, None


def write_text(path: Path, text: str, encoding: str, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding=encoding)
    if private and os.name != "nt":
        path.chmod(0o600)


def read_ims_properties(path: Path) -> Dict[str, str]:
    """Read the three ASCII property keys used by the analysed runtime."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ToolError(f"无法读取 ims.properties: {path}") from exc

    result: Dict[str, str] = {}
    for key in ("license.file.name", "licensor.name", "licensor.file.name"):
        pattern = re.compile(
            rb"(?m)^[ \t]*" + re.escape(key.encode("ascii"))
            + rb"[ \t]*(?:=|:)[ \t]*([^\r\n]*)"
        )
        matches = pattern.findall(raw)
        if len(matches) != 1:
            raise ToolError(
                f"ims.properties 中必须且只能有一个有效的 {key}，实际找到 {len(matches)} 个"
            )
        try:
            result[key] = matches[0].decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise ToolError(f"ims.properties 的 {key} 不是 ASCII 文本") from exc

    if not result["licensor.name"]:
        raise ToolError("ims.properties 的 licensor.name 不能为空")
    if result["license.file.name"].lower() != "ims.license":
        raise ToolError(
            "当前系统 license.file.name 不是 ims.license；为避免混用另一套授权，已停止"
        )
    return result


def write_split_ims_properties(source: Path, target: Path) -> Dict[str, str]:
    """Change only licensor.file.name while preserving all other bytes and line endings."""
    values = read_ims_properties(source)
    raw = source.read_bytes()
    pattern = re.compile(
        rb"(?m)^([ \t]*licensor\.file\.name[ \t]*(?:=|:)[ \t]*)([^\r\n]*)(\r?)$"
    )
    replacement = LICENSE_CERT_NAME.encode("ascii")
    updated, count = pattern.subn(
        lambda match: match.group(1) + replacement + match.group(3),
        raw,
    )
    if count != 1:
        raise ToolError(
            f"修改 licensor.file.name 失败：预期 1 行，实际匹配 {count} 行"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(updated)
    patched = read_ims_properties(target)
    if patched["licensor.file.name"] != LICENSE_CERT_NAME:
        raise ToolError("生成后的 ims.properties 未正确指向新 License 证书")
    return patched


def run_java_issuer(request: Dict[str, Any], output_dir: Path) -> None:
    """Generate and verify the trio with the Java 8 JCA implementation."""
    tool_dir = Path(__file__).resolve().parent
    core_jar = tool_dir / "LicenseJavaCore.jar"
    lib_dir = tool_dir / "lib"
    if not core_jar.is_file():
        raise ToolError(f"缺少 Java 核心: {core_jar}")
    jackson = sorted(lib_dir.glob("jackson-*.jar"))
    if len(jackson) < 3:
        raise ToolError(f"Java 核心依赖不完整: {lib_dir}")
    java = shutil.which("java")
    if not java:
        raise ToolError("未找到 java，请安装或配置 Java 8 以上运行环境")
    request_path = output_dir.parent / "java-issue-request.json"
    write_text(request_path, json_text(request, pretty=True), "utf-8", private=True)
    classpath = os.pathsep.join([str(core_jar)] + [str(path) for path in jackson])
    process = subprocess.run(
        [java, "-cp", classpath, "LicenseJavaCore", "generate", str(request_path), str(output_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        request_path.unlink()
    except OSError:
        pass
    if process.returncode != 0 or "JAVA_GENERATE_AND_VERIFY_OK" not in process.stdout:
        raise ToolError("Java 生成或回读验证失败:\n" + process.stdout[-6000:])


def run_java_guard_verifier(cer_path: Path) -> str:
    """Execute the same JCA public-decrypt checks hidden in the PGFA MyBatis classes."""
    tool_dir = Path(__file__).resolve().parent
    core_jar = tool_dir / "LicenseJavaCore.jar"
    lib_dir = tool_dir / "lib"
    java = shutil.which("java")
    if not java:
        raise ToolError("未找到 java，请安装或配置 Java 8 以上运行环境")
    jackson = sorted(lib_dir.glob("jackson-*.jar"))
    classpath = os.pathsep.join([str(core_jar)] + [str(path) for path in jackson])
    process = subprocess.run(
        [java, "-cp", classpath, "LicenseJavaCore", "verify-guard", str(cer_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if process.returncode != 0 or "JAVA_PGFA_GUARD_VERIFY_OK" not in process.stdout:
        raise ToolError(
            "所选 pangus.cer 不能通过原 JAR 的启动保护；禁止生成部署包:\n"
            + process.stdout[-4000:]
        )
    return process.stdout.strip()


def read_json(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ToolError(f"无法读取 JSON 配置: {path}") from exc
    if not isinstance(value, dict):
        raise ToolError("配置顶层必须是 JSON 对象")
    return value


def normalize_mac(value: str) -> str:
    compact = re.sub(r"[^0-9A-Fa-f]", "", value)
    if len(compact) != 12:
        raise ToolError(f"MAC 地址格式无效: {value!r}")
    return "-".join(compact[index:index + 2] for index in range(0, 12, 2)).upper()


def normalize_macs(value: Any) -> List[str]:
    candidates: List[str] = []
    if isinstance(value, str):
        pattern = r"(?i)(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2}"
        candidates = re.findall(pattern, value)
        if not candidates and value.strip():
            candidates = [part for part in re.split(r"[,;\s]+", value) if part]
    elif isinstance(value, list):
        candidates = [str(item) for item in value]
    else:
        raise ToolError("client_macs 必须是字符串或数组")
    result: List[str] = []
    for candidate in candidates:
        normalized = normalize_mac(candidate)
        if normalized not in result:
            result.append(normalized)
    if not result:
        raise ToolError("至少需要一个 MAC 地址")
    return result


def decode_readme(path: Path) -> str:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "gb18030", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ToolError("readMe.txt 不是 UTF-8、GB18030 或 GBK 编码")


def first_group(pattern: str, text: str, label: str, flags: int = re.MULTILINE) -> str:
    match = re.search(pattern, text, flags)
    if not match:
        raise ToolError(f"readMe.txt 缺少字段: {label}")
    return match.group(1).strip()


def dedupe_preserve(values: Iterable[str]) -> List[str]:
    result: List[str] = []
    seen = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def import_readme(path: Path) -> Dict[str, Any]:
    text = decode_readme(path).replace("\r\n", "\n").replace("\r", "\n")
    tenant = first_group(r"^租户[ \t]*[：:][ \t]*(.+)$", text, "租户").upper()
    mac_text = first_group(r"^MAC地址[ \t]*[：:][ \t]*(.+)$", text, "MAC地址")
    customer_code = first_group(r"^客户编码[ \t]*[：:][ \t]*(.+)$", text, "客户编码")
    customer_name = first_group(r"^客户名称[ \t]*[：:][ \t]*(.+)$", text, "客户名称")
    user_total = int(first_group(r"^用户数[ \t]*[：:][ \t]*(\d+)[ \t]*$", text, "用户数"))

    products: List[Dict[str, Any]] = []
    warnings: List[str] = []
    product_pattern = re.compile(
        r"^(.+?)\s{2,}(.+?)\s{2,}(\d+)\s+(\d+)\s+(\d+)\s+"
        r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*$"
    )
    for line in text.splitlines():
        match = product_pattern.match(line.strip())
        if not match:
            continue
        source_code, system_name = match.group(1).strip(), match.group(2).strip()
        mapping = PRODUCT_CODE_MAP.get(source_code.lower())
        if not mapping:
            mapping = "REPLACE_MAPPING_FOR_" + re.sub(r"[^A-Za-z0-9]+", "_", source_code).upper()
            warnings.append(f"系统编码 {source_code!r} 没有内置映射，需要手工填写 product_code")
        warehouse_num, line_num, terminal_num = map(int, match.group(3, 4, 5))
        nonzero_dimensions = sum(value > 0 for value in (warehouse_num, line_num, terminal_num))
        if nonzero_dimensions > 1:
            warnings.append(
                f"{source_code} 的仓库数/产线数/客户端数有多个非零值；client_num 取最大值"
            )
        products.append(
            {
                "source_code": source_code,
                "system_name": system_name,
                "product_code": mapping,
                "warehouse_num": warehouse_num,
                "production_line_num": line_num,
                "terminal_num": terminal_num,
                "client_num": max(warehouse_num, line_num, terminal_num),
                "user_limit_num": user_total,
                "start_date": match.group(6),
                "end_date": match.group(7),
                "product_version": "3",
                "total_amount": -1,
                "amount_pre_group": 0,
                "record_pre_group": 1000,
                "product_detail_licenses": [],
            }
        )
    if not products:
        raise ToolError("readMe.txt 中没有识别到产品授权行")

    all_starts = [parse_datetime(item["start_date"], "产品开始时间") for item in products]
    all_ends = [parse_datetime(item["end_date"], "产品结束时间") for item in products]

    control_text = first_group(r"^是否管控[ \t]*[：:][ \t]*(.*)$", text, "是否管控")
    control_mode = 0 if "不管控" in control_text else 1
    brand_text = first_group(r"^非受控品牌编码[ \t]*[：:][ \t]*(.*)$", text, "非受控品牌编码")
    brands = [item for item in re.split(r"[,，;；:\s]+", brand_text) if item]
    camera_text = first_group(r"^摄像头控制模式[ \t]*[：:][ \t]*(.*)$", text, "摄像头控制模式")
    camera_control_mode = 0 if "不可用" in camera_text else 1

    device_section = text.split("设备编码：", 1)
    if len(device_section) == 1:
        device_section = text.split("设备编码:", 1)
    raw_device_ids: List[str] = []
    if len(device_section) == 2:
        raw_device_ids = [
            line.strip().upper()
            for line in device_section[1].splitlines()
            if re.fullmatch(r"[0-9A-Fa-f]{12}", line.strip())
        ]
    device_ids = dedupe_preserve(raw_device_ids)
    duplicate_count = len(raw_device_ids) - len(device_ids)
    if duplicate_count:
        warnings.append(
            f"设备编码共 {len(raw_device_ids)} 行，去重后 {len(device_ids)} 个，移除重复 {duplicate_count} 行"
        )

    partners = dedupe_preserve(["IMS", tenant])
    return {
        "format": "MES-LICENSE-CONFIG-1",
        "licensor_name": "请填写 ims.properties 中的 licensor.name",
        "java_text_encoding": "UTF-8",
        "licensor_file_name": "pangus.cer",
        "license_partners": partners,
        "tenant": tenant,
        "customer_code": customer_code,
        "customer_name": customer_name,
        "client_macs": normalize_macs(mac_text),
        "user_total_num": user_total,
        "overall_start_date": min(all_starts).strftime(DATE_FORMAT),
        "overall_end_date": max(all_ends).strftime(DATE_FORMAT),
        "include_core_products": True,
        "products": products,
        "device": {
            "control_mode": control_mode,
            "camera_control_mode": camera_control_mode,
            "uncontrolled_device_brands": dedupe_preserve(brands),
            "device_ids": device_ids,
        },
        "_import_warnings": warnings,
    }


def get_int(value: Any, field: str, minimum: Optional[int] = None) -> int:
    if isinstance(value, bool):
        raise ToolError(f"{field} 必须是整数")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"{field} 必须是整数") from exc
    if minimum is not None and result < minimum:
        raise ToolError(f"{field} 不能小于 {minimum}")
    return result


def client_num_role(product_code: Any) -> str:
    """Return the business meaning of ProductLicenseDto.clientNum."""
    code = str(product_code or "").strip().upper()
    return CLIENT_NUM_ROLES.get(code, "其他授权数")


def key_license_quantities(products: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    """Extract important product quantities without changing the product list."""
    by_code = {
        str(item.get("productCode", "")).strip().upper(): get_int(
            item.get("clientNum", 0),
            f"{item.get('productCode', '产品')}.clientNum",
            0,
        )
        for item in products
        if isinstance(item, dict)
    }
    return {
        code: by_code[code]
        for code in KEY_QUANTITY_PRODUCT_CODES
        if code in by_code
    }


def format_key_license_quantities(products: Sequence[Dict[str, Any]]) -> str:
    quantities = key_license_quantities(products)
    parts = []
    for code in KEY_QUANTITY_PRODUCT_CODES:
        if code in quantities:
            parts.append(f"{KEY_QUANTITY_LABELS[code]} {quantities[code]}")
    return " | ".join(parts) if parts else "无关键数量产品"


def normalize_editor_device(device: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(device, dict):
        raise ToolError("设备授权 device 必须是 JSON 对象")
    normalized = dict(device)
    for field in ("controlMode", "cameraControlMode"):
        if field in normalized:
            normalized[field] = get_int(normalized[field], field, 0)
    for field in ("deviceIds", "uncontrolledDeviceBrands"):
        if field in normalized and not isinstance(normalized[field], list):
            raise ToolError(f"{field} 必须是 JSON 数组")
    return normalized


def validate_config(config: Dict[str, Any]) -> Dict[str, Any]:
    if config.get("format") != "MES-LICENSE-CONFIG-1":
        raise ToolError("配置 format 必须是 MES-LICENSE-CONFIG-1")
    licensor_name = str(config.get("licensor_name", "")).strip()
    if licensor_name in PLACEHOLDER_LICENSOR_NAMES:
        raise ToolError("请先填写部署环境 ims.properties 中完全一致的 licensor.name")
    encoding = str(config.get("java_text_encoding", "UTF-8")).strip()
    try:
        "测试".encode(encoding)
    except LookupError as exc:
        raise ToolError(f"未知字符编码: {encoding}") from exc

    partners_value = config.get("license_partners")
    if not isinstance(partners_value, list) or not partners_value:
        raise ToolError("license_partners 至少需要 IMS")
    partners = dedupe_preserve(str(item).strip().upper() for item in partners_value if str(item).strip())
    if "IMS" not in partners:
        raise ToolError("license_partners 必须包含 IMS")
    for partner in partners:
        if not re.fullmatch(r"[A-Z0-9_-]+", partner):
            raise ToolError(f"租户编码不适合作为 licence 文件名: {partner!r}")

    user_total = get_int(config.get("user_total_num"), "user_total_num", 1)
    overall_start = str(config.get("overall_start_date", "")).strip()
    overall_end = str(config.get("overall_end_date", "")).strip()
    if parse_datetime(overall_start, "overall_start_date") >= parse_datetime(overall_end, "overall_end_date"):
        raise ToolError("overall_start_date 必须早于 overall_end_date")
    macs = normalize_macs(config.get("client_macs"))

    products_value = config.get("products")
    if not isinstance(products_value, list) or not products_value:
        raise ToolError("products 不能为空")
    products: List[Dict[str, Any]] = []
    codes = set()
    for index, item in enumerate(products_value, 1):
        if not isinstance(item, dict):
            raise ToolError(f"products[{index}] 必须是对象")
        code = str(item.get("product_code", "")).strip().upper()
        if not code or code.startswith("REPLACE_MAPPING_FOR_"):
            raise ToolError(f"products[{index}].product_code 尚未正确映射")
        if code in codes:
            raise ToolError(f"产品编码重复: {code}")
        codes.add(code)
        start_date = str(item.get("start_date", overall_start)).strip()
        end_date = str(item.get("end_date", overall_end)).strip()
        if parse_datetime(start_date, f"{code}.start_date") >= parse_datetime(end_date, f"{code}.end_date"):
            raise ToolError(f"{code} 的开始时间必须早于结束时间")
        products.append(
            {
                "amountPreGroup": get_int(item.get("amount_pre_group", 0), f"{code}.amount_pre_group", 0),
                "clientNum": get_int(item.get("client_num", 0), f"{code}.client_num", 0),
                "endDate": end_date,
                "productCode": code,
                "productDetailLicenses": item.get("product_detail_licenses", []),
                "productVersion": str(item.get("product_version", "3")),
                "recordPreGroup": get_int(item.get("record_pre_group", 1000), f"{code}.record_pre_group", 0),
                "startDate": start_date,
                "totalAmount": get_int(item.get("total_amount", -1), f"{code}.total_amount"),
                "userLimitNum": get_int(item.get("user_limit_num", user_total), f"{code}.user_limit_num", 0),
            }
        )
    if config.get("include_core_products", True):
        for code in CORE_PRODUCT_CODES:
            if code in codes:
                continue
            products.append(
                {
                    "amountPreGroup": 0,
                    "clientNum": 0,
                    "endDate": overall_end,
                    "productCode": code,
                    "productDetailLicenses": [],
                    "productVersion": "1",
                    "recordPreGroup": 1000,
                    "startDate": overall_start,
                    "totalAmount": -1,
                    "userLimitNum": user_total,
                }
            )

    device_value = config.get("device", {})
    if not isinstance(device_value, dict):
        raise ToolError("device 必须是对象")
    control_mode = get_int(device_value.get("control_mode", 0), "device.control_mode", 0)
    camera_mode = get_int(
        device_value.get("camera_control_mode", 0),
        "device.camera_control_mode",
        0,
    )
    if control_mode not in (0, 1):
        raise ToolError("device.control_mode 只能是 0（不管控）或 1（管控）")
    ids_value = device_value.get("device_ids", [])
    brands_value = device_value.get("uncontrolled_device_brands", [])
    if not isinstance(ids_value, list) or not isinstance(brands_value, list):
        raise ToolError("device_ids 和 uncontrolled_device_brands 必须是数组")
    device_ids = dedupe_preserve(str(item).strip().upper() for item in ids_value if str(item).strip())
    for device_id in device_ids:
        if not re.fullmatch(r"[0-9A-F]{12}", device_id):
            raise ToolError(f"设备编码必须是 12 位十六进制: {device_id!r}")
    brands = dedupe_preserve(str(item).strip() for item in brands_value if str(item).strip())
    device: Dict[str, Any] = {
        "cameraControlMode": camera_mode,
        "controlMode": control_mode,
    }
    if device_ids:
        device["deviceIds"] = device_ids
    if brands:
        device["uncontrolledDeviceBrands"] = brands

    return {
        "licensor_name": licensor_name,
        "encoding": encoding,
        "partners": partners,
        "user_total": user_total,
        "overall_start": overall_start,
        "overall_end": overall_end,
        "macs": macs,
        "products": products,
        "device": device,
        "customer_code": str(config.get("customer_code", "")),
        "customer_name": str(config.get("customer_name", "")),
    }


def build_single_license(
    partner: str,
    normalized: Dict[str, Any],
    root_key: Dict[str, int],
    client_key: Dict[str, int],
    generated_at: str,
) -> str:
    encoding = normalized["encoding"]
    client_public_b64 = b64encode(public_key_der(client_key))
    data = {
        "clientName": partner,
        "clientMac": ":".join(normalized["macs"]),
        "startDate": normalized["overall_start"],
        "endDate": normalized["overall_end"],
    }
    outer = {
        "sign": md5withrsa_sign(normalized["licensor_name"], client_key, encoding),
        "data": private_encrypt_text(json_text(data), client_key, encoding),
        "limit": private_encrypt_text(json_text(normalized["products"]), client_key, encoding),
        "date": generated_at,
        "key": private_encrypt_text(client_public_b64, root_key, encoding),
        "clientSign": md5withrsa_sign(partner, client_key, encoding),
        "userTotalNum": normalized["user_total"],
        "device": private_encrypt_text(json_text(normalized["device"]), client_key, encoding),
    }
    return private_encrypt_text(json_text(outer), root_key, encoding)


def inspect_license(
    cer_path: Path,
    license_path: Path,
    licensor_name: Optional[str] = None,
    encoding: str = "UTF-8",
) -> Dict[str, Any]:
    root_public = parse_public_key_der(b64decode(cer_path.read_text(encoding="ascii")))
    outer_text = public_decrypt_text(
        license_path.read_text(encoding="ascii"),
        root_public,
        encoding,
    )
    try:
        outer = json.loads(outer_text)
    except json.JSONDecodeError as exc:
        raise ToolError("外层 licence 明文不是有效 JSON") from exc
    required = ("sign", "data", "limit", "key", "clientSign", "userTotalNum")
    missing = [name for name in required if name not in outer]
    if missing:
        raise ToolError("licence 缺少字段: " + ", ".join(missing))
    client_public_text = public_decrypt_text(outer["key"], root_public, encoding)
    client_public = parse_public_key_der(b64decode(client_public_text))
    try:
        data = json.loads(public_decrypt_text(outer["data"], client_public, encoding))
        products = json.loads(public_decrypt_text(outer["limit"], client_public, encoding))
        device = (
            json.loads(public_decrypt_text(outer["device"], client_public, encoding))
            if outer.get("device")
            else None
        )
    except json.JSONDecodeError as exc:
        raise ToolError("licence 内层明文不是有效 JSON") from exc
    partner = str(data.get("clientName", ""))
    client_sign_valid = md5withrsa_verify(
        partner,
        client_public,
        str(outer["clientSign"]),
        encoding,
    )
    licensor_sign_valid: Optional[bool] = None
    if licensor_name is not None:
        licensor_sign_valid = md5withrsa_verify(
            licensor_name,
            client_public,
            str(outer["sign"]),
            encoding,
        )
    return {
        "file": license_path.name,
        "rootPublicKeyBits": root_public["n"].bit_length(),
        "clientPublicKeyBits": client_public["n"].bit_length(),
        "generatedAt": outer.get("date"),
        "userTotalNum": outer["userTotalNum"],
        "data": data,
        "products": products,
        "device": device,
        "verification": {
            "clientSign": client_sign_valid,
            "licensorSign": licensor_sign_valid,
            "licensorNameChecked": licensor_name,
        },
    }


def decode_license_document(
    cer_path: Path,
    license_path: Path,
    encoding: str = "UTF-8",
) -> Dict[str, Any]:
    """Decode one licence while retaining every original field for lossless editing."""
    try:
        root_public = parse_public_key_der(b64decode(cer_path.read_text(encoding="ascii")))
    except OSError as exc:
        raise ToolError(f"无法读取解密公钥: {cer_path}") from exc
    try:
        license_text = license_path.read_text(encoding="ascii")
    except OSError as exc:
        raise ToolError(f"无法读取 License: {license_path}") from exc
    outer_text = public_decrypt_text(license_text, root_public, encoding)
    try:
        outer = json.loads(outer_text)
    except json.JSONDecodeError as exc:
        raise ToolError("外层 licence 明文不是有效 JSON") from exc
    if not isinstance(outer, dict):
        raise ToolError("外层 licence 明文必须是 JSON 对象")
    required = ("sign", "data", "limit", "key", "clientSign", "userTotalNum")
    missing = [name for name in required if name not in outer]
    if missing:
        raise ToolError("licence 缺少字段: " + ", ".join(missing))

    client_public_text = public_decrypt_text(str(outer["key"]), root_public, encoding)
    client_public = parse_public_key_der(b64decode(client_public_text))
    try:
        data = json.loads(public_decrypt_text(str(outer["data"]), client_public, encoding))
        products = json.loads(public_decrypt_text(str(outer["limit"]), client_public, encoding))
        device = (
            json.loads(public_decrypt_text(str(outer["device"]), client_public, encoding))
            if outer.get("device")
            else {}
        )
    except json.JSONDecodeError as exc:
        raise ToolError("licence 内层明文不是有效 JSON") from exc
    if not isinstance(data, dict):
        raise ToolError("licence data 必须是 JSON 对象")
    if not isinstance(products, list) or not all(isinstance(item, dict) for item in products):
        raise ToolError("licence limit 必须是产品对象数组")
    if not isinstance(device, dict):
        raise ToolError("licence device 必须是 JSON 对象")
    partner = str(data.get("clientName", ""))
    if not partner:
        raise ToolError("licence data.clientName 不能为空")
    if not md5withrsa_verify(
        partner,
        client_public,
        str(outer["clientSign"]),
        encoding,
    ):
        raise ToolError("当前 licence 的 clientSign 校验失败")
    return {
        "file": license_path.name,
        "licensePath": str(license_path.resolve()),
        "cerPath": str(cer_path.resolve()),
        "encoding": encoding,
        "rootPublic": root_public,
        "clientPublic": client_public,
        "rootFingerprint": public_key_fingerprint(root_public),
        "clientFingerprint": public_key_fingerprint(client_public),
        "outer": outer,
        "data": data,
        "products": products,
        "device": device,
        "userTotalNum": get_int(outer["userTotalNum"], "userTotalNum", 1),
    }


def atomic_replace_directory(source: Path, destination: Path) -> Optional[Path]:
    backup: Optional[Path] = None
    if destination.exists():
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = destination.with_name(destination.name + ".previous-" + stamp)
        suffix = 1
        while backup.exists():
            backup = destination.with_name(
                destination.name + f".previous-{stamp}-{suffix}"
            )
            suffix += 1
        destination.replace(backup)
    try:
        source.replace(destination)
    except Exception:
        if backup is not None and backup.exists() and not destination.exists():
            backup.replace(destination)
        raise
    return backup


def build_output(
    config_path: Path,
    output_dir: Path,
    key_bundle_path: Optional[Path],
) -> Dict[str, Any]:
    config = read_json(config_path)
    normalized = validate_config(config)
    if key_bundle_path:
        root_key, client_key = load_key_bundle(key_bundle_path)
        key_source = "reused:" + key_bundle_path.name
    else:
        print("正在生成兼容 Java 的两组 1024 位 RSA 密钥，请稍候...", file=sys.stderr)
        root_key, client_key = generate_rsa_key(), generate_rsa_key()
        key_source = "new"

    resolved_output = output_dir.resolve()
    if resolved_output == Path.cwd().resolve() or resolved_output == Path(resolved_output.anchor):
        raise ToolError("输出目录不能是当前工作目录或文件系统根目录")
    output_parent = resolved_output.parent
    output_parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}-", dir=output_parent))
    try:
        deploy_dir = temporary / "deploy"
        private_dir = temporary / "private"
        inspection_dir = temporary / "inspection"
        deploy_dir.mkdir(parents=True)
        private_dir.mkdir(parents=True)
        inspection_dir.mkdir(parents=True)
        if os.name != "nt":
            private_dir.chmod(0o700)

        write_text(
            temporary / "effective_config.json",
            json_text(config, pretty=True),
            "utf-8",
        )

        cer_path = deploy_dir / "pangus.cer"
        write_text(cer_path, b64encode(public_key_der(root_key)), "ascii")
        save_key_bundle(private_dir / "issuer_keys.json", root_key, client_key)
        write_text(
            private_dir / "pangus.key",
            b64encode(private_key_der(root_key)),
            "ascii",
            private=True,
        )
        write_text(
            private_dir / "client.key",
            b64encode(private_key_der(client_key)),
            "ascii",
            private=True,
        )
        write_text(
            private_dir / "client.cer",
            b64encode(public_key_der(client_key)),
            "ascii",
            private=True,
        )

        generated_at = now_text()
        inspection_results: List[Dict[str, Any]] = []
        for partner in normalized["partners"]:
            name = partner.lower() + ".license"
            license_path = deploy_dir / name
            write_text(
                license_path,
                build_single_license(partner, normalized, root_key, client_key, generated_at),
                "ascii",
            )
            inspection = inspect_license(
                cer_path,
                license_path,
                normalized["licensor_name"],
                normalized["encoding"],
            )
            if not inspection["verification"]["clientSign"]:
                raise ToolError(f"内部验证失败: {name} clientSign")
            if not inspection["verification"]["licensorSign"]:
                raise ToolError(f"内部验证失败: {name} licensorSign")
            inspection_results.append(inspection)
            write_text(
                inspection_dir / (name + ".decoded.json"),
                json_text(inspection, pretty=True),
                "utf-8",
            )

        deployment_files = [cer_path] + sorted(deploy_dir.glob("*.license"))
        manifest = {
            "toolVersion": TOOL_VERSION,
            "generatedAt": generated_at,
            "keySource": key_source,
            "compatibility": {
                "rsaBits": RSA_BITS,
                "rsaBlockBytes": RSA_BYTES,
                "rsaPlaintextBlockBytes": MAX_PRIVATE_ENCRYPT_BLOCK,
                "signature": "MD5withRSA",
                "textEncoding": normalized["encoding"],
            },
            "licenceSummary": {
                "partners": normalized["partners"],
                "customerCode": normalized["customer_code"],
                "customerName": normalized["customer_name"],
                "macs": normalized["macs"],
                "userTotalNum": normalized["user_total"],
                "startDate": normalized["overall_start"],
                "endDate": normalized["overall_end"],
                "productCount": len(normalized["products"]),
                "deviceControlMode": normalized["device"].get("controlMode"),
                "deviceIdCount": len(normalized["device"].get("deviceIds", [])),
            },
            "deployFiles": [
                {
                    "name": path.name,
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
                for path in deployment_files
            ],
            "verification": [item["verification"] for item in inspection_results],
            "notes": [
                "deploy 目录中的文件用于复制到 WEB-INF/classes",
                "private 目录只用于以后重新签发，不能部署或外发",
                "应用内授权存在永久缓存，替换文件后必须重启应用",
                "ims_partner_auth 有有效记录时数据库授权优先于文件授权",
            ],
        }
        write_text(temporary / "manifest.json", json_text(manifest, pretty=True), "utf-8")
        write_text(
            temporary / "DEPLOY_FILES.txt",
            "\n".join(path.name for path in deployment_files) + "\n",
            "utf-8",
        )
        atomic_replace_directory(temporary, resolved_output)
        return manifest
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def normalize_editor_products(
    products: Sequence[Dict[str, Any]],
    overall_start: str,
    overall_end: str,
    user_total: int,
) -> List[Dict[str, Any]]:
    if not products:
        raise ToolError("产品授权列表不能为空")
    normalized: List[Dict[str, Any]] = []
    seen = set()
    for index, original in enumerate(products, 1):
        if not isinstance(original, dict):
            raise ToolError(f"第 {index} 个产品不是对象")
        item = dict(original)
        code = str(item.get("productCode", "")).strip().upper()
        if not code:
            raise ToolError(f"第 {index} 个产品编码为空")
        if code in seen:
            raise ToolError(f"产品编码重复: {code}")
        seen.add(code)
        start_date = str(item.get("startDate", overall_start)).strip()
        end_date = str(item.get("endDate", overall_end)).strip()
        if parse_datetime(start_date, f"{code}.startDate") >= parse_datetime(
            end_date, f"{code}.endDate"
        ):
            raise ToolError(f"{code} 的开始时间必须早于结束时间")
        details = item.get("productDetailLicenses", [])
        if not isinstance(details, list):
            raise ToolError(f"{code}.productDetailLicenses 必须是数组")
        item.update(
            {
                "amountPreGroup": get_int(
                    item.get("amountPreGroup", 0), f"{code}.amountPreGroup", 0
                ),
                "clientNum": get_int(item.get("clientNum", 0), f"{code}.clientNum", 0),
                "endDate": end_date,
                "productCode": code,
                "productDetailLicenses": details,
                "productVersion": str(item.get("productVersion", "3")),
                "recordPreGroup": get_int(
                    item.get("recordPreGroup", 1000), f"{code}.recordPreGroup", 0
                ),
                "startDate": start_date,
                "totalAmount": get_int(item.get("totalAmount", -1), f"{code}.totalAmount"),
                "userLimitNum": get_int(
                    item.get("userLimitNum", user_total), f"{code}.userLimitNum", 0
                ),
            }
        )
        normalized.append(item)
    return normalized


def synchronize_product_end_and_users(
    products: Sequence[Dict[str, Any]],
    overall_start: str,
    end_date: str,
    user_total: Any,
) -> Tuple[List[Dict[str, Any]], str, int]:
    """Return an atomically updated product list for the two global fields."""
    normalized_start = str(overall_start).strip()
    normalized_end = str(end_date).strip()
    parsed_end = parse_datetime(normalized_end, "整体结束时间")
    if parse_datetime(normalized_start, "整体开始时间") >= parsed_end:
        raise ToolError("整体开始时间必须早于结束时间")
    normalized_user_total = get_int(user_total, "用户总数", 1)

    updated: List[Dict[str, Any]] = []
    for index, original in enumerate(products, 1):
        if not isinstance(original, dict):
            raise ToolError(f"第 {index} 个产品不是对象")
        item = dict(original)
        code = str(item.get("productCode", f"第 {index} 个产品")).strip()
        product_start = str(item.get("startDate", normalized_start)).strip()
        if parse_datetime(product_start, f"{code}.startDate") >= parsed_end:
            raise ToolError(f"{code} 的开始时间必须早于新的结束时间")
        item["endDate"] = normalized_end
        item["userLimitNum"] = normalized_user_total
        updated.append(item)

    return updated, normalized_end, normalized_user_total


def build_edited_output(
    output_dir: Path,
    source_document: Dict[str, Any],
    data: Dict[str, Any],
    products: Sequence[Dict[str, Any]],
    device: Dict[str, Any],
    user_total: int,
    root_key: Dict[str, int],
    client_key: Dict[str, int],
    licensor_name: Optional[str],
) -> Dict[str, Any]:
    """Issue exactly one edited licence and keep unrelated source fields untouched."""
    validate_private_key(root_key, "root")
    validate_private_key(client_key, "client")
    encoding = str(source_document.get("encoding", "UTF-8"))
    partner = str(data.get("clientName", "")).strip().upper()
    if not re.fullmatch(r"[A-Z0-9_-]+", partner):
        raise ToolError("客户编码只能包含字母、数字、下划线和短横线")
    client_macs = normalize_macs(data.get("clientMac", ""))
    start_date = str(data.get("startDate", "")).strip()
    end_date = str(data.get("endDate", "")).strip()
    if parse_datetime(start_date, "客户开始时间") >= parse_datetime(end_date, "客户结束时间"):
        raise ToolError("客户开始时间必须早于结束时间")
    user_total = get_int(user_total, "用户总数", 1)
    normalized_products = normalize_editor_products(products, start_date, end_date, user_total)
    normalized_device = normalize_editor_device(device)

    output_data = dict(data)
    output_data.update(
        {
            "clientName": partner,
            "clientMac": ":".join(client_macs),
            "startDate": start_date,
            "endDate": end_date,
        }
    )
    root_public = public_key_part(root_key)
    client_public = public_key_part(client_key)
    source_client_public = source_document.get("clientPublic", {})
    same_client_key = public_keys_equal(client_public, source_client_public)
    source_outer = source_document.get("outer", {})
    if same_client_key and source_outer.get("sign"):
        sign = str(source_outer["sign"])
        sign_mode = "preserved-from-source"
        verify_licensor_name: Optional[str] = None
    else:
        effective_licensor = str(licensor_name or "").strip()
        if not effective_licensor:
            raise ToolError(
                "当前密钥与原 licence 的客户签名密钥不同，必须填写服务器 licensor.name 才能重签"
            )
        sign = md5withrsa_sign(effective_licensor, client_key, encoding)
        sign_mode = "resigned"
        verify_licensor_name = effective_licensor

    generated_at = now_text()
    outer = dict(source_outer)
    outer.update(
        {
            "sign": sign,
            "data": private_encrypt_text(json_text(output_data), client_key, encoding),
            "limit": private_encrypt_text(
                json_text(normalized_products), client_key, encoding
            ),
            "date": generated_at,
            "key": private_encrypt_text(
                b64encode(public_key_der(client_public)), root_key, encoding
            ),
            "clientSign": md5withrsa_sign(partner, client_key, encoding),
            "userTotalNum": user_total,
            "device": private_encrypt_text(json_text(normalized_device), client_key, encoding),
        }
    )
    license_text = private_encrypt_text(json_text(outer), root_key, encoding)

    resolved_output = output_dir.resolve()
    if resolved_output == Path.cwd().resolve() or resolved_output == Path(resolved_output.anchor):
        raise ToolError("输出目录不能是当前工作目录或文件系统根目录")
    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{resolved_output.name}-", dir=resolved_output.parent)
    )
    try:
        deploy_dir = temporary / "deploy"
        private_dir = temporary / "private"
        inspection_dir = temporary / "inspection"
        deploy_dir.mkdir(parents=True)
        private_dir.mkdir(parents=True)
        inspection_dir.mkdir(parents=True)
        if os.name != "nt":
            private_dir.chmod(0o700)

        cer_path = deploy_dir / "pangus.cer"
        license_path = deploy_dir / (partner.lower() + ".license")
        write_text(cer_path, b64encode(public_key_der(root_public)), "ascii")
        write_text(license_path, license_text, "ascii")
        save_key_bundle(
            private_dir / "issuer_keys.json",
            root_key,
            client_key,
            str(licensor_name or "").strip() or None,
        )
        write_text(
            private_dir / "pangus.key",
            b64encode(private_key_der(root_key)),
            "ascii",
            private=True,
        )
        write_text(
            private_dir / "client.key",
            b64encode(private_key_der(client_key)),
            "ascii",
            private=True,
        )

        inspection = inspect_license(
            cer_path,
            license_path,
            verify_licensor_name,
            encoding,
        )
        if inspection["verification"]["clientSign"] is not True:
            raise ToolError("生成后 clientSign 自检失败")
        if sign_mode == "resigned" and inspection["verification"]["licensorSign"] is not True:
            raise ToolError("生成后 licensor sign 自检失败")
        if (
            inspection["data"] != output_data
            or inspection["products"] != normalized_products
            or inspection["device"] != normalized_device
            or inspection["userTotalNum"] != user_total
        ):
            raise ToolError("生成后反向解密结果与编辑内容不一致")
        write_text(
            inspection_dir / (license_path.name + ".decoded.json"),
            json_text(inspection, pretty=True),
            "utf-8",
        )

        deploy_files = [cer_path, license_path]
        manifest = {
            "toolVersion": TOOL_VERSION,
            "generatedAt": generated_at,
            "sourceLicense": source_document.get("file"),
            "sourceLicenseSha256": sha256_file(Path(str(source_document["licensePath"]))),
            "partner": partner,
            "signMode": sign_mode,
            "rootFingerprint": public_key_fingerprint(root_public),
            "clientFingerprint": public_key_fingerprint(client_public),
            "productCount": len(normalized_products),
            "userTotalNum": user_total,
            "keyLicenseQuantities": key_license_quantities(normalized_products),
            "allProductFieldsRoundTripVerified": True,
            "deployFiles": [
                {
                    "name": path.name,
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
                for path in deploy_files
            ],
            "verification": inspection["verification"],
            "notes": [
                "本次只生成当前加载的单份 licence，不会自动生成或合并其他租户授权",
                "deploy 目录用于部署；private 目录只能离线保管",
                "替换文件后必须完整重启 JVM 才能清除授权缓存",
            ],
        }
        write_text(temporary / "manifest.json", json_text(manifest, pretty=True), "utf-8")
        write_text(
            temporary / "DEPLOY_FILES.txt",
            "pangus.cer\n" + license_path.name + "\n",
            "utf-8",
        )
        atomic_replace_directory(temporary, resolved_output)
        return manifest
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def common_config_from_documents(
    ims_document: Dict[str, Any],
    pgpg_document: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate the server pair and return its one shared editable configuration."""
    problems: List[str] = []
    if str(ims_document.get("data", {}).get("clientName", "")).upper() != "IMS":
        problems.append("IMS 文件中的 clientName 不是 IMS")
    if str(pgpg_document.get("data", {}).get("clientName", "")).upper() != "PGPG":
        problems.append("PGPG 文件中的 clientName 不是 PGPG")
    if not public_keys_equal(ims_document["rootPublic"], pgpg_document["rootPublic"]):
        problems.append("两份 licence 的根公钥不同")
    if not public_keys_equal(ims_document["clientPublic"], pgpg_document["clientPublic"]):
        problems.append("两份 licence 的客户公钥不同")

    ims_data = dict(ims_document["data"])
    pgpg_data = dict(pgpg_document["data"])
    ims_data.pop("clientName", None)
    pgpg_data.pop("clientName", None)
    if ims_data != pgpg_data:
        problems.append("两份 licence 的 data 配置不同")
    if ims_document["products"] != pgpg_document["products"]:
        problems.append("两份 licence 的产品授权列表不同")
    if ims_document["device"] != pgpg_document["device"]:
        problems.append("两份 licence 的设备授权不同")
    if ims_document["userTotalNum"] != pgpg_document["userTotalNum"]:
        problems.append("两份 licence 的用户总数不同")
    if ims_document["outer"].get("sign") != pgpg_document["outer"].get("sign"):
        problems.append("两份 licence 的 licensor sign 不同")
    if ims_document.get("encoding") != pgpg_document.get("encoding"):
        problems.append("两份 licence 的文本编码不同")
    if problems:
        raise ToolError("服务器双 licence 一致性校验失败：\n- " + "\n- ".join(problems))
    return {
        "data": ims_data,
        "products": [dict(item) for item in ims_document["products"]],
        "device": dict(ims_document["device"]),
        "userTotalNum": ims_document["userTotalNum"],
        "encoding": ims_document["encoding"],
        "rootFingerprint": ims_document["rootFingerprint"],
        "clientFingerprint": ims_document["clientFingerprint"],
    }


def build_dual_output(
    output_dir: Path,
    ims_document: Dict[str, Any],
    pgpg_document: Dict[str, Any],
    common_data: Dict[str, Any],
    products: Sequence[Dict[str, Any]],
    device: Dict[str, Any],
    user_total: int,
    root_key: Dict[str, int],
    client_key: Dict[str, int],
    guard_cer_path: Path,
    ims_properties_path: Path,
    licensor_name: str,
) -> Dict[str, Any]:
    """Generate a split license CER and matching IMS/PGPG pair without replacing the guard CER."""
    common_config_from_documents(ims_document, pgpg_document)
    properties_values = read_ims_properties(ims_properties_path)
    validate_private_key(root_key, "root")
    validate_private_key(client_key, "client")
    effective_licensor = str(licensor_name).strip()
    if not effective_licensor:
        raise ToolError("licensor.name 不能为空")
    if properties_values["licensor.name"] != effective_licensor:
        raise ToolError(
            "界面 licensor.name 与所选 ims.properties 不一致；禁止使用错误签名原文"
        )
    source_guard_cer = guard_cer_path
    if not source_guard_cer.is_file():
        raise ToolError(f"原启动保护 pangus.cer 不存在: {source_guard_cer}")
    guard_report = run_java_guard_verifier(source_guard_cer)
    encoding = str(ims_document.get("encoding", "UTF-8"))
    output_data = dict(common_data)
    output_data.pop("clientName", None)
    macs = normalize_macs(output_data.get("clientMac", ""))
    start_date = str(output_data.get("startDate", "")).strip()
    end_date = str(output_data.get("endDate", "")).strip()
    if parse_datetime(start_date, "客户开始时间") >= parse_datetime(end_date, "客户结束时间"):
        raise ToolError("客户开始时间必须早于结束时间")
    output_data.update(
        {
            "clientMac": ":".join(macs),
            "startDate": start_date,
            "endDate": end_date,
        }
    )
    user_total = get_int(user_total, "用户总数", 1)
    normalized_products = normalize_editor_products(products, start_date, end_date, user_total)
    normalized_device = normalize_editor_device(device)

    root_public = public_key_part(root_key)
    client_public = public_key_part(client_key)
    generated_at = now_text()

    resolved_output = output_dir.resolve()
    if resolved_output == Path.cwd().resolve() or resolved_output == Path(resolved_output.anchor):
        raise ToolError("输出目录不能是当前工作目录或文件系统根目录")
    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{resolved_output.name}-", dir=resolved_output.parent)
    )
    try:
        deploy_dir = temporary / "deploy"
        config_dir = temporary / "config"
        private_dir = temporary / "private"
        inspection_dir = temporary / "inspection"
        deploy_dir.mkdir(parents=True)
        config_dir.mkdir(parents=True)
        private_dir.mkdir(parents=True)
        inspection_dir.mkdir(parents=True)
        if os.name != "nt":
            private_dir.chmod(0o700)

        java_dir = temporary / "java-generated"
        java_dir.mkdir(parents=True)
        run_java_issuer(
            {
                "encoding": encoding,
                "licensorName": effective_licensor,
                "rootPrivateKey": b64encode(private_key_der(root_key)),
                "clientPrivateKey": b64encode(private_key_der(client_key)),
                "commonData": output_data,
                "products": normalized_products,
                "device": normalized_device,
                "userTotalNum": user_total,
            },
            java_dir,
        )
        cer_path = deploy_dir / LICENSE_CERT_NAME
        ims_path = deploy_dir / "ims.license"
        pgpg_path = deploy_dir / "pgpg.license"
        shutil.copy2(java_dir / "pangus.cer", cer_path)
        shutil.copy2(java_dir / "ims.license", ims_path)
        shutil.copy2(java_dir / "pgpg.license", pgpg_path)
        shutil.copy2(java_dir / "java-verification.json", inspection_dir / "java-verification.json")
        shutil.rmtree(java_dir)
        patched_properties_path = config_dir / IMS_PROPERTIES_NAME
        patched_properties = write_split_ims_properties(
            ims_properties_path,
            patched_properties_path,
        )
        write_text(
            inspection_dir / "pgfa-startup-guard-verification.txt",
            guard_report + "\n",
            "utf-8",
        )
        save_key_bundle(
            private_dir / "issuer_keys.json",
            root_key,
            client_key,
            effective_licensor,
        )
        write_text(
            private_dir / "pangus.key",
            b64encode(private_key_der(root_key)),
            "ascii",
            private=True,
        )
        write_text(
            private_dir / "client.key",
            b64encode(private_key_der(client_key)),
            "ascii",
            private=True,
        )
        write_text(
            private_dir / "client.cer",
            b64encode(public_key_der(client_public)),
            "ascii",
            private=True,
        )

        inspections: Dict[str, Dict[str, Any]] = {}
        for partner, path in (("IMS", ims_path), ("PGPG", pgpg_path)):
            inspection = inspect_license(
                cer_path,
                path,
                effective_licensor,
                encoding,
            )
            expected_data = dict(output_data)
            expected_data["clientName"] = partner
            if inspection["verification"]["clientSign"] is not True:
                raise ToolError(f"{partner} clientSign 自检失败")
            if inspection["verification"]["licensorSign"] is not True:
                raise ToolError(f"{partner} licensor sign 自检失败")
            if (
                inspection["data"] != expected_data
                or inspection["products"] != normalized_products
                or inspection["device"] != normalized_device
                or inspection["userTotalNum"] != user_total
            ):
                raise ToolError(f"{partner} 反向解密结果与公共配置不一致")
            inspections[partner] = inspection
            write_text(
                inspection_dir / (path.name + ".decoded.json"),
                json_text(inspection, pretty=True),
                "utf-8",
            )

        common_config_from_documents(
            decode_license_document(cer_path, ims_path, encoding),
            decode_license_document(cer_path, pgpg_path, encoding),
        )
        deploy_files = [cer_path, ims_path, pgpg_path]
        manifest = {
            "toolVersion": TOOL_VERSION,
            "generatedAt": generated_at,
            "licensorName": effective_licensor,
            "sourceFiles": {
                "guard-pangus.cer": sha256_file(source_guard_cer),
                "current-license.cer": sha256_file(Path(str(ims_document["cerPath"]))),
                "ims.license": sha256_file(Path(str(ims_document["licensePath"]))),
                "pgpg.license": sha256_file(Path(str(pgpg_document["licensePath"]))),
                "ims.properties": sha256_file(ims_properties_path),
            },
            "guardCertificate": {
                "name": GUARD_CERT_NAME,
                "action": "KEEP_UNCHANGED",
                "sha256": sha256_file(source_guard_cer),
                "javaGuardVerification": True,
            },
            "licenseCertificate": {
                "name": LICENSE_CERT_NAME,
                "action": "ADD",
                "sha256": sha256_file(cer_path),
            },
            "effectiveProperties": patched_properties,
            "rootFingerprint": public_key_fingerprint(root_public),
            "clientFingerprint": public_key_fingerprint(client_public),
            "productCount": len(normalized_products),
            "userTotalNum": user_total,
            "keyLicenseQuantities": key_license_quantities(normalized_products),
            "allProductFieldsRoundTripVerified": True,
            "deployFiles": [
                {
                    "name": path.name,
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
                for path in deploy_files
            ],
            "configFiles": [
                {
                    "name": patched_properties_path.name,
                    "size": patched_properties_path.stat().st_size,
                    "sha256": sha256_file(patched_properties_path),
                    "serverPath": "/home/app/ims-mes/tomcat/war/configprod/ims.properties",
                }
            ],
            "verification": {
                partner: inspection["verification"]
                for partner, inspection in inspections.items()
            },
            "generationCore": "Java 8 JCA/JCE Cipher.getInstance(RSA) + MD5withRSA",
            "notes": [
                "IMS 与 PGPG 使用同一公共配置、根密钥和客户密钥",
                "clientName 与 clientSign 分别按 IMS、PGPG 生成",
                "原 pangus.cer 与 PGFA JAR 启动保护绑定，必须原样保留",
                f"新增 {LICENSE_CERT_NAME} 专门用于解密新 licence",
                f"config/ims.properties 已只修改 licensor.file.name={LICENSE_CERT_NAME}",
                "saas.properties 不修改",
                "private 目录只能离线保管，禁止部署或外发",
            ],
        }
        write_text(temporary / "manifest.json", json_text(manifest, pretty=True), "utf-8")
        write_text(
            temporary / "DEPLOY_FILES.txt",
            "部署到 WEB-INF/classes 的三个文件：\n"
            f"{LICENSE_CERT_NAME}\nims.license\npgpg.license\n\n"
            "部署到 tomcat/war/configprod 的配置：\n"
            "config/ims.properties\n\n"
            "原：licensor.file.name=pangus.cer\n"
            "修改为：licensor.file.name=pangus-license-v2.cer\n\n"
            "必须保留且禁止替换：\n"
            "WEB-INF/classes/pangus.cer\n\n"
            "不需要修改：\n"
            "saas.properties\n",
            "utf-8",
        )
        atomic_replace_directory(temporary, resolved_output)
        return manifest
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def command_import_readme(args: argparse.Namespace) -> None:
    source = Path(args.readme)
    output = Path(args.output)
    config = import_readme(source)
    write_text(output, json_text(config, pretty=True), "utf-8")
    print(f"已生成配置: {output.resolve()}")
    for warning in config.get("_import_warnings", []):
        print(f"提示: {warning}")
    print("下一步请填写 licensor_name，再执行 build。")


def command_build(args: argparse.Namespace) -> None:
    manifest = build_output(
        Path(args.config),
        Path(args.output),
        Path(args.keys) if args.keys else None,
    )
    print(f"生成完成: {Path(args.output).resolve()}")
    print("部署文件: " + ", ".join(item["name"] for item in manifest["deployFiles"]))
    summary = manifest["licenceSummary"]
    print(
        f"用户数={summary['userTotalNum']} 产品数={summary['productCount']} "
        f"设备数={summary['deviceIdCount']}"
    )


def command_build_readme(args: argparse.Namespace) -> None:
    config = import_readme(Path(args.readme))
    config["licensor_name"] = args.licensor_name
    config["java_text_encoding"] = args.encoding
    for warning in config.get("_import_warnings", []):
        print(f"提示: {warning}")
    with tempfile.TemporaryDirectory(prefix="mes-license-readme-") as temp_name:
        config_path = Path(temp_name) / "effective_config.json"
        write_text(config_path, json_text(config, pretty=True), "utf-8")
        manifest = build_output(
            config_path,
            Path(args.output),
            Path(args.keys) if args.keys else None,
        )
    print(f"生成完成: {Path(args.output).resolve()}")
    print("部署文件: " + ", ".join(item["name"] for item in manifest["deployFiles"]))
    summary = manifest["licenceSummary"]
    print(
        f"用户数={summary['userTotalNum']} 产品数={summary['productCount']} "
        f"设备数={summary['deviceIdCount']}"
    )


def command_inspect(args: argparse.Namespace) -> None:
    result = inspect_license(
        Path(args.cer),
        Path(args.license),
        args.licensor_name,
        args.encoding,
    )
    output = json_text(result, pretty=True)
    if args.output:
        write_text(Path(args.output), output, "utf-8")
        print(f"检查结果已保存: {Path(args.output).resolve()}")
    else:
        sys.stdout.write(output)
    if not result["verification"]["clientSign"]:
        raise ToolError("clientSign 验证失败")
    if args.licensor_name is not None and not result["verification"]["licensorSign"]:
        raise ToolError("licensorSign 验证失败")


def command_selftest(_: argparse.Namespace) -> None:
    with tempfile.TemporaryDirectory(prefix="mes-license-selftest-") as temp_name:
        temp = Path(temp_name)
        config = {
            "format": "MES-LICENSE-CONFIG-1",
            "licensor_name": "MES-LICENSE-SELFTEST",
            "java_text_encoding": "UTF-8",
            "licensor_file_name": "pangus.cer",
            "license_partners": ["IMS", "PGPG"],
            "tenant": "PGPG",
            "customer_code": "SELFTEST",
            "customer_name": "自检",
            "client_macs": ["02-00-00-00-00-01"],
            "user_total_num": 5,
            "overall_start_date": "2026-01-01 00:00:00",
            "overall_end_date": "2099-12-31 15:30:00",
            "include_core_products": True,
            "products": [
                {
                    "product_code": "SYSTEM_IMS_MES",
                    "client_num": 2,
                    "user_limit_num": 5,
                    "start_date": "2026-01-01 00:00:00",
                    "end_date": "2099-12-31 15:30:00",
                    "product_version": "3",
                }
            ],
            "device": {
                "control_mode": 0,
                "camera_control_mode": 0,
                "uncontrolled_device_brands": [],
                "device_ids": ["001122334455"],
            },
        }
        config_path = temp / "config.json"
        write_text(config_path, json_text(config, pretty=True), "utf-8")
        output_dir = temp / "output"
        manifest = build_output(config_path, output_dir, None)
        if len(manifest["deployFiles"]) != 3:
            raise ToolError("自检部署文件数量错误")
        for name in ("ims.license", "pgpg.license"):
            result = inspect_license(
                output_dir / "deploy" / "pangus.cer",
                output_dir / "deploy" / name,
                "MES-LICENSE-SELFTEST",
                "UTF-8",
            )
            if result["verification"] != {
                "clientSign": True,
                "licensorSign": True,
                "licensorNameChecked": "MES-LICENSE-SELFTEST",
            }:
                raise ToolError(f"自检签名失败: {name}")
        quantity_sample = [
            {"productCode": "SYSTEM_IMS_MES", "clientNum": 52},
            {"productCode": "SYSTEM_IMS_MES_SMT", "clientNum": 9},
            {"productCode": "SYSTEM_IMS_WMS", "clientNum": 93},
            {"productCode": "SYSTEM_IMS_SSOP", "clientNum": 310},
            {"productCode": "SYSTEM_IMS_IOT", "clientNum": 1000},
        ]
        if key_license_quantities(quantity_sample).get("SYSTEM_IMS_WMS") != 93:
            raise ToolError("自检 WMS 仓库数映射失败")
        if client_num_role("SYSTEM_IMS_WMS") != "仓库数":
            raise ToolError("自检 WMS clientNum 用途失败")
        if "WMS仓库数 93" not in format_key_license_quantities(quantity_sample):
            raise ToolError("自检关键授权数摘要失败")
    print("SELFTEST OK")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PGFA/MES 离线 licence 与 pangus.cer 生成、检查工具"
    )
    parser.add_argument("--version", action="version", version=TOOL_VERSION)
    subparsers = parser.add_subparsers(dest="command", required=True)

    import_parser = subparsers.add_parser(
        "import-readme",
        help="把原 readMe.txt 转换为可审核 JSON 配置",
    )
    import_parser.add_argument("readme", help="readMe.txt 路径")
    import_parser.add_argument("-o", "--output", default="license_config.json")
    import_parser.set_defaults(func=command_import_readme)

    build_parser_command = subparsers.add_parser(
        "build",
        help="根据 JSON 配置生成 pangus.cer 与 licence 文件",
    )
    build_parser_command.add_argument("config", help="license_config.json 路径")
    build_parser_command.add_argument("-o", "--output", default="output")
    build_parser_command.add_argument(
        "--keys",
        help="复用以前 output/private/issuer_keys.json；不指定则轮换为新信任根",
    )
    build_parser_command.set_defaults(func=command_build)

    build_readme_parser = subparsers.add_parser(
        "build-readme",
        help="直接读取原 readMe.txt 并生成全部文件",
    )
    build_readme_parser.add_argument("readme", help="readMe.txt 路径")
    build_readme_parser.add_argument(
        "--licensor-name",
        required=True,
        help="部署环境 ims.properties 中完全一致的 licensor.name",
    )
    build_readme_parser.add_argument("--encoding", default="UTF-8")
    build_readme_parser.add_argument("-o", "--output", default="output")
    build_readme_parser.add_argument(
        "--keys",
        help="复用以前 output/private/issuer_keys.json；不指定则轮换为新信任根",
    )
    build_readme_parser.set_defaults(func=command_build_readme)

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="只读解码并验证现有或新生成的 licence",
    )
    inspect_parser.add_argument("cer", help="pangus.cer 路径")
    inspect_parser.add_argument("license", help="licence 文件路径")
    inspect_parser.add_argument("--licensor-name", help="提供后同时验证 sign")
    inspect_parser.add_argument("--encoding", default="UTF-8")
    inspect_parser.add_argument("-o", "--output")
    inspect_parser.set_defaults(func=command_inspect)

    selftest_parser = subparsers.add_parser("selftest", help="运行纯 Python 完整自检")
    selftest_parser.set_defaults(func=command_selftest)
    return parser


def launch_legacy_gui() -> None:
    """Launch the dependency-free Tkinter editor and issuer UI.

    The GUI deliberately calls the same validated build_output() path as the CLI.
    It does not contain a second implementation of the licence format.
    """
    try:
        import queue
        import threading
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:
        raise ToolError(
            "当前 Python 没有安装 Tkinter；可安装 Tk 支持，或使用命令行 build/build-readme"
        ) from exc

    def split_items(value: str) -> List[str]:
        return [item for item in re.split(r"[,，;；\s]+", value) if item]

    def java_property_unescape(value: str) -> str:
        def unicode_replacement(match: re.Match[str]) -> str:
            return chr(int(match.group(1), 16))

        result = re.sub(r"\\u([0-9a-fA-F]{4})", unicode_replacement, value)
        replacements = {
            r"\t": "\t",
            r"\n": "\n",
            r"\r": "\r",
            r"\f": "\f",
            r"\ ": " ",
            r"\=": "=",
            r"\:": ":",
            r"\\": "\\",
        }
        for old, new in replacements.items():
            result = result.replace(old, new)
        return result

    def read_licensor_name(path: Path) -> str:
        raw = path.read_bytes()
        text: Optional[str] = None
        for encoding in ("utf-8-sig", "gb18030", "iso-8859-1"):
            try:
                text = raw.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            raise ToolError(f"无法识别 properties 文件编码: {path}")
        logical_lines: List[str] = []
        pending = ""
        for physical in text.splitlines():
            line = pending + physical.lstrip() if pending else physical
            slash_count = len(line) - len(line.rstrip("\\"))
            if slash_count % 2:
                pending = line[:-1]
                continue
            logical_lines.append(line)
            pending = ""
        if pending:
            logical_lines.append(pending)
        for line in logical_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "!")):
                continue
            match = re.match(r"^licensor\.name\s*(?:=|:)\s*(.*)$", stripped)
            if match:
                value = java_property_unescape(match.group(1).strip())
                if value:
                    return value
        raise ToolError("所选文件中没有找到非空的 licensor.name")

    def initial_config() -> Dict[str, Any]:
        start = dt.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        return {
            "format": "MES-LICENSE-CONFIG-1",
            "licensor_name": "",
            "java_text_encoding": "UTF-8",
            "licensor_file_name": "pangus.cer",
            "license_partners": ["IMS", "PGPG"],
            "tenant": "PGPG",
            "customer_code": "",
            "customer_name": "",
            "client_macs": [],
            "user_total_num": 10,
            "overall_start_date": start.strftime(DATE_FORMAT),
            "overall_end_date": "2099-12-31 23:59:59",
            "include_core_products": True,
            "products": [],
            "device": {
                "control_mode": 0,
                "camera_control_mode": 0,
                "uncontrolled_device_brands": [],
                "device_ids": [],
            },
        }

    class JsonValueDialog:
        def __init__(
            self,
            parent: Any,
            title: str,
            value: Any,
            expected_type: Any,
            on_save: Any,
            help_text: str,
        ) -> None:
            self.expected_type = expected_type
            self.on_save = on_save
            self.window = tk.Toplevel(parent)
            self.window.title(title)
            self.window.geometry("850x620")
            self.window.minsize(680, 480)
            self.window.transient(parent)
            self.window.grab_set()
            body = ttk.Frame(self.window, padding=12)
            body.pack(fill="both", expand=True)
            ttk.Label(body, text=help_text, wraplength=800).pack(
                fill="x", pady=(0, 8)
            )
            editor_frame = ttk.Frame(body)
            editor_frame.pack(fill="both", expand=True)
            self.editor = tk.Text(editor_frame, wrap="none", undo=True)
            vertical = ttk.Scrollbar(
                editor_frame, orient="vertical", command=self.editor.yview
            )
            horizontal = ttk.Scrollbar(
                editor_frame, orient="horizontal", command=self.editor.xview
            )
            self.editor.configure(
                yscrollcommand=vertical.set,
                xscrollcommand=horizontal.set,
            )
            self.editor.grid(row=0, column=0, sticky="nsew")
            vertical.grid(row=0, column=1, sticky="ns")
            horizontal.grid(row=1, column=0, sticky="ew")
            editor_frame.rowconfigure(0, weight=1)
            editor_frame.columnconfigure(0, weight=1)
            self.editor.insert("1.0", json_text(value, pretty=True))
            actions = ttk.Frame(body)
            actions.pack(fill="x", pady=(10, 0))
            ttk.Button(actions, text="校验并保存", command=self.save).pack(
                side="left", padx=(0, 6)
            )
            ttk.Button(actions, text="取消", command=self.window.destroy).pack(
                side="left", padx=6
            )
            ttk.Label(actions, text="Ctrl+S 保存").pack(side="right")
            self.window.bind("<Control-s>", lambda _event: self.save())
            self.window.bind("<Escape>", lambda _event: self.window.destroy())
            self.editor.focus_set()

        def save(self) -> None:
            try:
                value = json.loads(self.editor.get("1.0", "end-1c"))
                if not isinstance(value, self.expected_type):
                    expected = "JSON 对象" if self.expected_type is dict else "JSON 数组"
                    raise ToolError(f"内容必须是{expected}")
                self.on_save(value)
                self.window.destroy()
            except (ToolError, json.JSONDecodeError) as exc:
                messagebox.showerror("JSON 配置错误", str(exc), parent=self.window)

    class ProductDialog:
        FIELD_DEFINITIONS = (
            ("product_code", "产品编码", 38),
            ("system_name", "产品名称（备注）", 38),
            ("client_num", "产线/客户端数", 18),
            ("user_limit_num", "用户上限", 18),
            ("start_date", "开始时间", 25),
            ("end_date", "结束时间", 25),
            ("product_version", "产品版本", 18),
        )

        def __init__(
            self,
            parent: Any,
            product: Dict[str, Any],
            on_save: Any,
            title: str,
        ) -> None:
            self.parent = parent
            self.on_save = on_save
            self.window = tk.Toplevel(parent)
            self.window.title(title)
            self.window.resizable(False, False)
            self.window.transient(parent)
            self.window.grab_set()
            body = ttk.Frame(self.window, padding=16)
            body.grid(sticky="nsew")
            self.variables: Dict[str, Any] = {}
            for row, (key, label, width) in enumerate(self.FIELD_DEFINITIONS):
                ttk.Label(body, text=label + "：").grid(
                    row=row, column=0, sticky="e", padx=(0, 8), pady=5
                )
                default = product.get(key, "")
                variable = tk.StringVar(value=str(default))
                self.variables[key] = variable
                ttk.Entry(body, textvariable=variable, width=width).grid(
                    row=row, column=1, sticky="w", pady=5
                )
            actions = ttk.Frame(body)
            actions.grid(row=len(self.FIELD_DEFINITIONS), column=0, columnspan=2, pady=(12, 0))
            ttk.Button(actions, text="保存", command=self.save).pack(side="left", padx=5)
            ttk.Button(actions, text="取消", command=self.window.destroy).pack(side="left", padx=5)
            self.window.bind("<Return>", lambda _event: self.save())
            self.window.bind("<Escape>", lambda _event: self.window.destroy())
            self.window.after(50, lambda: self.window.focus_force())

        def save(self) -> None:
            try:
                product_code = self.variables["product_code"].get().strip().upper()
                if not product_code:
                    raise ToolError("产品编码不能为空")
                client_num = get_int(self.variables["client_num"].get(), "客户端数", 0)
                user_limit = get_int(self.variables["user_limit_num"].get(), "用户上限", 0)
                start_date = self.variables["start_date"].get().strip()
                end_date = self.variables["end_date"].get().strip()
                if parse_datetime(start_date, "产品开始时间") >= parse_datetime(end_date, "产品结束时间"):
                    raise ToolError("产品开始时间必须早于结束时间")
                result = {
                    "product_code": product_code,
                    "system_name": self.variables["system_name"].get().strip(),
                    "client_num": client_num,
                    "user_limit_num": user_limit,
                    "start_date": start_date,
                    "end_date": end_date,
                    "product_version": self.variables["product_version"].get().strip() or "3",
                    "total_amount": -1,
                    "amount_pre_group": 0,
                    "record_pre_group": 1000,
                    "product_detail_licenses": [],
                }
                self.on_save(result)
                self.window.destroy()
            except ToolError as exc:
                messagebox.showerror("产品配置错误", str(exc), parent=self.window)

    class LicenseGeneratorGUI:
        def __init__(self, root: Any) -> None:
            self.root = root
            self.root.title(f"MES Licence / CER 生成工具 v{TOOL_VERSION}")
            self.root.geometry("1180x820")
            self.root.minsize(1000, 700)
            self.products: List[Dict[str, Any]] = []
            self.job_queue: Any = queue.Queue()
            self.generating = False

            base = Path(__file__).resolve().parent
            self.output_dir = tk.StringVar(value=str(base / "output"))
            self.key_mode = tk.StringVar(value="new")
            self.key_bundle = tk.StringVar(value="")
            self.licensor_name = tk.StringVar(value="")
            self.encoding = tk.StringVar(value="UTF-8")
            self.tenant = tk.StringVar(value="PGPG")
            self.customer_code = tk.StringVar(value="")
            self.customer_name = tk.StringVar(value="")
            self.client_macs = tk.StringVar(value="")
            self.user_total = tk.StringVar(value="10")
            initial = initial_config()
            self.start_date = tk.StringVar(value=initial["overall_start_date"])
            self.end_date = tk.StringVar(value=initial["overall_end_date"])
            self.include_core = tk.BooleanVar(value=True)
            self.control_mode = tk.StringVar(value="不管控 (0)")
            self.camera_mode = tk.StringVar(value="不可用 (0)")
            self.brands = tk.StringVar(value="")
            self.status = tk.StringVar(value="就绪：请手工填写、导入 readMe.txt 或加载 JSON 配置")

            self.setup_style()
            self.setup_ui()

        def setup_style(self) -> None:
            style = ttk.Style(self.root)
            for theme in ("vista", "clam"):
                if theme in style.theme_names():
                    try:
                        style.theme_use(theme)
                        break
                    except tk.TclError:
                        pass
            style.configure("Primary.TButton", padding=(14, 7))
            style.configure("Danger.TLabel", foreground="#a33")
            style.configure("Status.TLabel", foreground="#174f86")

        def setup_ui(self) -> None:
            toolbar = ttk.Frame(self.root, padding=(10, 10, 10, 4))
            toolbar.pack(fill="x")
            ttk.Button(toolbar, text="导入 readMe.txt", command=self.import_readme_file).pack(
                side="left", padx=(0, 6)
            )
            ttk.Button(toolbar, text="加载 JSON 配置", command=self.load_config_file).pack(
                side="left", padx=6
            )
            ttk.Button(toolbar, text="保存当前配置", command=self.save_config_file).pack(
                side="left", padx=6
            )
            ttk.Separator(toolbar, orient="vertical").pack(
                side="left", fill="y", padx=10
            )
            self.generate_button = ttk.Button(
                toolbar,
                text="生成 CER + IMS + 租户 Licence",
                style="Primary.TButton",
                command=self.generate,
            )
            self.generate_button.pack(side="left", padx=6)
            ttk.Button(toolbar, text="清空重填", command=self.reset_form).pack(
                side="right", padx=6
            )

            self.notebook = ttk.Notebook(self.root)
            self.notebook.pack(fill="both", expand=True, padx=10, pady=6)
            self.basic_tab = ttk.Frame(self.notebook, padding=14)
            self.product_tab = ttk.Frame(self.notebook, padding=10)
            self.device_tab = ttk.Frame(self.notebook, padding=14)
            self.notebook.add(self.basic_tab, text="1. 基本授权")
            self.notebook.add(self.product_tab, text="2. 产品授权")
            self.notebook.add(self.device_tab, text="3. 设备、密钥与输出")
            self.setup_basic_tab()
            self.setup_product_tab()
            self.setup_device_tab()

            footer = ttk.Frame(self.root, padding=(10, 4, 10, 10))
            footer.pack(fill="x")
            ttk.Label(footer, textvariable=self.status, style="Status.TLabel").pack(
                side="left", fill="x", expand=True
            )
            ttk.Label(footer, text="生成后程序会自动解密并验证全部签名").pack(side="right")

        def setup_basic_tab(self) -> None:
            issuer = ttk.LabelFrame(self.basic_tab, text="运行环境（必须准确）", padding=12)
            issuer.pack(fill="x", pady=(0, 10))
            issuer.columnconfigure(1, weight=1)
            ttk.Label(issuer, text="licensor.name：").grid(row=0, column=0, sticky="e", pady=5)
            ttk.Entry(issuer, textvariable=self.licensor_name, width=70).grid(
                row=0, column=1, sticky="ew", padx=6, pady=5
            )
            ttk.Button(issuer, text="从 ims.properties 读取", command=self.load_properties).grid(
                row=0, column=2, padx=(6, 0), pady=5
            )
            ttk.Label(issuer, text="Java 文本编码：").grid(row=1, column=0, sticky="e", pady=5)
            ttk.Combobox(
                issuer,
                textvariable=self.encoding,
                values=("UTF-8", "GBK", "GB18030"),
                width=16,
                state="normal",
            ).grid(row=1, column=1, sticky="w", padx=6, pady=5)
            ttk.Label(
                issuer,
                text="此名称参与 sign 校验，必须与服务器配置逐字符一致。",
                style="Danger.TLabel",
            ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

            customer = ttk.LabelFrame(self.basic_tab, text="客户与授权范围", padding=12)
            customer.pack(fill="both", expand=True)
            customer.columnconfigure(1, weight=1)
            customer.columnconfigure(3, weight=1)
            rows = (
                ("租户编码", self.tenant, "客户编码", self.customer_code),
                ("客户名称", self.customer_name, "用户总数", self.user_total),
                ("整体开始时间", self.start_date, "整体结束时间", self.end_date),
            )
            for row, (label1, var1, label2, var2) in enumerate(rows):
                ttk.Label(customer, text=label1 + "：").grid(
                    row=row, column=0, sticky="e", pady=7
                )
                ttk.Entry(customer, textvariable=var1, width=36).grid(
                    row=row, column=1, sticky="ew", padx=(5, 18), pady=7
                )
                ttk.Label(customer, text=label2 + "：").grid(
                    row=row, column=2, sticky="e", pady=7
                )
                ttk.Entry(customer, textvariable=var2, width=36).grid(
                    row=row, column=3, sticky="ew", padx=5, pady=7
                )
            ttk.Label(customer, text="服务器 MAC：").grid(row=3, column=0, sticky="ne", pady=7)
            ttk.Entry(customer, textvariable=self.client_macs).grid(
                row=3, column=1, columnspan=3, sticky="ew", padx=5, pady=7
            )
            ttk.Label(
                customer,
                text="多个 MAC 可用冒号、逗号、空格或换行分隔；程序统一转换为 XX-XX-XX-XX-XX-XX。",
            ).grid(row=4, column=1, columnspan=3, sticky="w")
            ttk.Checkbutton(
                customer,
                text="自动加入系统所需的 11 个核心产品",
                variable=self.include_core,
            ).grid(row=5, column=1, columnspan=2, sticky="w", pady=(14, 4))
            ttk.Button(customer, text="把总人数和整体日期应用到全部产品", command=self.apply_globals).grid(
                row=5, column=3, sticky="e", pady=(14, 4)
            )
            ttk.Label(
                customer,
                text="输出固定包含 ims.license，并同时生成“租户编码小写.license”。客户编码/名称仅进入清单，不参与运行时验签。",
            ).grid(row=6, column=0, columnspan=4, sticky="w", pady=(14, 0))

        def setup_product_tab(self) -> None:
            actions = ttk.Frame(self.product_tab)
            actions.pack(fill="x", pady=(0, 8))
            ttk.Button(actions, text="新增产品", command=self.add_product).pack(side="left", padx=(0, 5))
            ttk.Button(actions, text="编辑选中", command=self.edit_product).pack(side="left", padx=5)
            ttk.Button(actions, text="删除选中", command=self.delete_products).pack(side="left", padx=5)
            ttk.Label(
                actions,
                text="双击行可编辑；核心产品无需手工加入。",
            ).pack(side="right")
            columns = (
                "code",
                "name",
                "client",
                "users",
                "start",
                "end",
                "version",
            )
            table_frame = ttk.Frame(self.product_tab)
            table_frame.pack(fill="both", expand=True)
            self.product_tree = ttk.Treeview(
                table_frame,
                columns=columns,
                show="headings",
                selectmode="extended",
            )
            headings = {
                "code": "产品编码",
                "name": "名称/备注",
                "client": "客户端数",
                "users": "用户上限",
                "start": "开始时间",
                "end": "结束时间",
                "version": "版本",
            }
            widths = {
                "code": 230,
                "name": 170,
                "client": 80,
                "users": 80,
                "start": 155,
                "end": 155,
                "version": 55,
            }
            for column in columns:
                self.product_tree.heading(column, text=headings[column])
                self.product_tree.column(
                    column,
                    width=widths[column],
                    minwidth=50,
                    anchor="center" if column in {"client", "users", "version"} else "w",
                )
            vertical = ttk.Scrollbar(
                table_frame, orient="vertical", command=self.product_tree.yview
            )
            horizontal = ttk.Scrollbar(
                table_frame, orient="horizontal", command=self.product_tree.xview
            )
            self.product_tree.configure(
                yscrollcommand=vertical.set,
                xscrollcommand=horizontal.set,
            )
            self.product_tree.grid(row=0, column=0, sticky="nsew")
            vertical.grid(row=0, column=1, sticky="ns")
            horizontal.grid(row=1, column=0, sticky="ew")
            table_frame.rowconfigure(0, weight=1)
            table_frame.columnconfigure(0, weight=1)
            self.product_tree.bind("<Double-1>", lambda _event: self.edit_product())

        def setup_device_tab(self) -> None:
            device = ttk.LabelFrame(self.device_tab, text="设备授权", padding=12)
            device.pack(fill="both", expand=True, pady=(0, 10))
            device.columnconfigure(1, weight=1)
            device.columnconfigure(3, weight=1)
            ttk.Label(device, text="是否管控：").grid(row=0, column=0, sticky="e", pady=5)
            ttk.Combobox(
                device,
                textvariable=self.control_mode,
                values=("不管控 (0)", "管控 (1)"),
                state="readonly",
                width=18,
            ).grid(row=0, column=1, sticky="w", padx=5, pady=5)
            ttk.Label(device, text="摄像头模式：").grid(row=0, column=2, sticky="e", pady=5)
            ttk.Combobox(
                device,
                textvariable=self.camera_mode,
                values=("不可用 (0)", "可用 (1)"),
                state="readonly",
                width=18,
            ).grid(row=0, column=3, sticky="w", padx=5, pady=5)
            ttk.Label(device, text="非受控品牌：").grid(row=1, column=0, sticky="e", pady=5)
            ttk.Entry(device, textvariable=self.brands).grid(
                row=1, column=1, columnspan=3, sticky="ew", padx=5, pady=5
            )
            ttk.Label(device, text="设备编码：").grid(row=2, column=0, sticky="ne", pady=5)
            text_frame = ttk.Frame(device)
            text_frame.grid(row=2, column=1, columnspan=3, sticky="nsew", padx=5, pady=5)
            self.device_ids = tk.Text(text_frame, height=8, wrap="word")
            device_scroll = ttk.Scrollbar(text_frame, command=self.device_ids.yview)
            self.device_ids.configure(yscrollcommand=device_scroll.set)
            self.device_ids.pack(side="left", fill="both", expand=True)
            device_scroll.pack(side="right", fill="y")
            ttk.Label(device, text="每行一个 12 位十六进制编码；生成时自动去重。",).grid(
                row=3, column=1, columnspan=3, sticky="w"
            )
            device.rowconfigure(2, weight=1)

            issue = ttk.LabelFrame(self.device_tab, text="签发密钥与输出", padding=12)
            issue.pack(fill="x")
            issue.columnconfigure(1, weight=1)
            key_line = ttk.Frame(issue)
            key_line.grid(row=0, column=0, columnspan=3, sticky="ew", pady=3)
            ttk.Radiobutton(
                key_line,
                text="生成新的根密钥和客户密钥",
                variable=self.key_mode,
                value="new",
                command=self.update_key_state,
            ).pack(side="left", padx=(0, 16))
            ttk.Radiobutton(
                key_line,
                text="复用以前的 issuer_keys.json（续签）",
                variable=self.key_mode,
                value="reuse",
                command=self.update_key_state,
            ).pack(side="left")
            ttk.Label(issue, text="密钥包：").grid(row=1, column=0, sticky="e", pady=5)
            self.key_entry = ttk.Entry(issue, textvariable=self.key_bundle)
            self.key_entry.grid(row=1, column=1, sticky="ew", padx=5, pady=5)
            self.key_button = ttk.Button(issue, text="浏览", command=self.choose_key_bundle)
            self.key_button.grid(row=1, column=2, pady=5)
            ttk.Label(issue, text="输出目录：").grid(row=2, column=0, sticky="e", pady=5)
            ttk.Entry(issue, textvariable=self.output_dir).grid(
                row=2, column=1, sticky="ew", padx=5, pady=5
            )
            ttk.Button(issue, text="浏览", command=self.choose_output).grid(row=2, column=2, pady=5)
            ttk.Label(
                issue,
                text="deploy 目录才复制到系统；private 目录只用于以后续签，禁止部署或外发。",
                style="Danger.TLabel",
            ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(8, 0))
            self.update_key_state()

        def update_key_state(self) -> None:
            enabled = self.key_mode.get() == "reuse"
            state = "normal" if enabled else "disabled"
            self.key_entry.configure(state=state)
            self.key_button.configure(state=state)

        def load_properties(self) -> None:
            path = filedialog.askopenfilename(
                title="选择 ims.properties",
                filetypes=(("Properties", "*.properties"), ("所有文件", "*")),
            )
            if not path:
                return
            try:
                value = read_licensor_name(Path(path))
                self.licensor_name.set(value)
                self.status.set(f"已从 {Path(path).name} 读取 licensor.name")
            except Exception as exc:
                messagebox.showerror("读取失败", str(exc), parent=self.root)

        def choose_key_bundle(self) -> None:
            path = filedialog.askopenfilename(
                title="选择以前保存的 issuer_keys.json",
                filetypes=(("Issuer keys", "issuer_keys.json"), ("JSON", "*.json"), ("所有文件", "*")),
            )
            if path:
                self.key_bundle.set(path)

        def choose_output(self) -> None:
            path = filedialog.askdirectory(title="选择输出目录")
            if path:
                self.output_dir.set(path)

        def refresh_products(self) -> None:
            self.product_tree.delete(*self.product_tree.get_children())
            for index, product in enumerate(self.products):
                self.product_tree.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(
                        product.get("product_code", ""),
                        product.get("system_name", ""),
                        product.get("client_num", 0),
                        product.get("user_limit_num", self.user_total.get()),
                        product.get("start_date", self.start_date.get()),
                        product.get("end_date", self.end_date.get()),
                        product.get("product_version", "3"),
                    ),
                )
            self.status.set(f"当前有 {len(self.products)} 个业务产品；核心产品将在生成时自动加入")

        def default_product(self) -> Dict[str, Any]:
            return {
                "product_code": "",
                "system_name": "",
                "client_num": 0,
                "user_limit_num": get_int(self.user_total.get() or "0", "用户总数", 0),
                "start_date": self.start_date.get().strip(),
                "end_date": self.end_date.get().strip(),
                "product_version": "3",
                "total_amount": -1,
                "amount_pre_group": 0,
                "record_pre_group": 1000,
                "product_detail_licenses": [],
            }

        def add_product(self) -> None:
            try:
                product = self.default_product()
            except ToolError as exc:
                messagebox.showerror("基本配置错误", str(exc), parent=self.root)
                return

            def save(value: Dict[str, Any]) -> None:
                self.products.append(value)
                self.refresh_products()

            ProductDialog(self.root, product, save, "新增产品授权")

        def edit_product(self) -> None:
            selected = self.product_tree.selection()
            if not selected:
                messagebox.showinfo("提示", "请先选中一个产品", parent=self.root)
                return
            index = int(selected[0])
            product = dict(self.products[index])

            def save(value: Dict[str, Any]) -> None:
                self.products[index] = value
                self.refresh_products()
                if str(index) in self.product_tree.get_children():
                    self.product_tree.selection_set(str(index))

            ProductDialog(self.root, product, save, "编辑产品授权")

        def delete_products(self) -> None:
            selected = self.product_tree.selection()
            if not selected:
                messagebox.showinfo("提示", "请先选择要删除的产品", parent=self.root)
                return
            indices = sorted((int(value) for value in selected), reverse=True)
            if not messagebox.askyesno(
                "确认删除", f"确定删除选中的 {len(indices)} 个产品？", parent=self.root
            ):
                return
            for index in indices:
                del self.products[index]
            self.refresh_products()

        def apply_globals(self) -> None:
            try:
                user_total = get_int(self.user_total.get(), "用户总数", 1)
                start = self.start_date.get().strip()
                end = self.end_date.get().strip()
                if parse_datetime(start, "整体开始时间") >= parse_datetime(end, "整体结束时间"):
                    raise ToolError("整体开始时间必须早于结束时间")
                for product in self.products:
                    product["user_limit_num"] = user_total
                    product["start_date"] = start
                    product["end_date"] = end
                self.refresh_products()
                self.status.set(f"已把用户上限 {user_total} 和整体日期应用到全部业务产品")
            except ToolError as exc:
                messagebox.showerror("基本配置错误", str(exc), parent=self.root)

        def set_config(self, config: Dict[str, Any]) -> None:
            self.licensor_name.set(str(config.get("licensor_name", "")))
            self.encoding.set(str(config.get("java_text_encoding", "UTF-8")))
            tenant = str(config.get("tenant", "")).strip().upper()
            if not tenant:
                partners = config.get("license_partners", [])
                tenant = next((str(item).upper() for item in partners if str(item).upper() != "IMS"), "IMS")
            self.tenant.set(tenant)
            self.customer_code.set(str(config.get("customer_code", "")))
            self.customer_name.set(str(config.get("customer_name", "")))
            macs = config.get("client_macs", [])
            self.client_macs.set(":".join(macs) if isinstance(macs, list) else str(macs))
            self.user_total.set(str(config.get("user_total_num", 10)))
            self.start_date.set(str(config.get("overall_start_date", "")))
            self.end_date.set(str(config.get("overall_end_date", "")))
            self.include_core.set(bool(config.get("include_core_products", True)))
            products = config.get("products", [])
            if not isinstance(products, list):
                raise ToolError("products 必须是数组")
            self.products = [dict(item) for item in products]
            device = config.get("device", {})
            if not isinstance(device, dict):
                raise ToolError("device 必须是对象")
            control = int(device.get("control_mode", 0))
            camera = int(device.get("camera_control_mode", 0))
            self.control_mode.set("管控 (1)" if control == 1 else "不管控 (0)")
            self.camera_mode.set("可用 (1)" if camera == 1 else "不可用 (0)")
            brands = device.get("uncontrolled_device_brands", [])
            self.brands.set(",".join(str(item) for item in brands))
            ids = device.get("device_ids", [])
            self.device_ids.delete("1.0", "end")
            self.device_ids.insert("1.0", "\n".join(str(item) for item in ids))
            self.refresh_products()

        def collect_config(self) -> Dict[str, Any]:
            tenant = self.tenant.get().strip().upper()
            if not tenant:
                raise ToolError("租户编码不能为空")
            ids_text = self.device_ids.get("1.0", "end")
            ids = dedupe_preserve(item.upper() for item in split_items(ids_text))
            config = {
                "format": "MES-LICENSE-CONFIG-1",
                "licensor_name": self.licensor_name.get().strip(),
                "java_text_encoding": self.encoding.get().strip() or "UTF-8",
                "licensor_file_name": "pangus.cer",
                "license_partners": dedupe_preserve(["IMS", tenant]),
                "tenant": tenant,
                "customer_code": self.customer_code.get().strip(),
                "customer_name": self.customer_name.get().strip(),
                "client_macs": self.client_macs.get().strip(),
                "user_total_num": get_int(self.user_total.get(), "用户总数", 1),
                "overall_start_date": self.start_date.get().strip(),
                "overall_end_date": self.end_date.get().strip(),
                "include_core_products": bool(self.include_core.get()),
                "products": [dict(item) for item in self.products],
                "device": {
                    "control_mode": 1 if self.control_mode.get().startswith("管控") else 0,
                    "camera_control_mode": 1 if self.camera_mode.get().startswith("可用") else 0,
                    "uncontrolled_device_brands": dedupe_preserve(split_items(self.brands.get())),
                    "device_ids": ids,
                },
            }
            return config

        def import_readme_file(self) -> None:
            path = filedialog.askopenfilename(
                title="选择 readMe.txt",
                filetypes=(("readMe 文本", "*.txt"), ("所有文件", "*")),
            )
            if not path:
                return
            existing_licensor = self.licensor_name.get().strip()
            try:
                config = import_readme(Path(path))
                if existing_licensor:
                    config["licensor_name"] = existing_licensor
                else:
                    config["licensor_name"] = ""
                self.set_config(config)
                warnings = config.get("_import_warnings", [])
                detail = (
                    f"已导入 {len(self.products)} 个业务产品、"
                    f"{len(config['device'].get('device_ids', []))} 个唯一设备编码。"
                )
                if warnings:
                    detail += "\n\n提示：\n- " + "\n- ".join(str(item) for item in warnings)
                messagebox.showinfo("导入完成", detail, parent=self.root)
                self.notebook.select(self.basic_tab)
            except Exception as exc:
                messagebox.showerror("导入失败", str(exc), parent=self.root)

        def load_config_file(self) -> None:
            path = filedialog.askopenfilename(
                title="选择 Licence JSON 配置",
                filetypes=(("JSON", "*.json"), ("所有文件", "*")),
            )
            if not path:
                return
            try:
                config = read_json(Path(path))
                self.set_config(config)
                self.status.set(f"已加载配置：{Path(path).name}")
            except Exception as exc:
                messagebox.showerror("加载失败", str(exc), parent=self.root)

        def save_config_file(self) -> None:
            try:
                config = self.collect_config()
            except Exception as exc:
                messagebox.showerror("配置错误", str(exc), parent=self.root)
                return
            path = filedialog.asksaveasfilename(
                title="保存当前配置",
                defaultextension=".json",
                initialfile="license_config.json",
                filetypes=(("JSON", "*.json"), ("所有文件", "*")),
            )
            if not path:
                return
            try:
                write_text(Path(path), json_text(config, pretty=True), "utf-8")
                self.status.set(f"配置已保存：{path}")
            except Exception as exc:
                messagebox.showerror("保存失败", str(exc), parent=self.root)

        def reset_form(self) -> None:
            if not messagebox.askyesno("确认", "清空当前界面并恢复默认值？", parent=self.root):
                return
            self.set_config(initial_config())
            self.status.set("已恢复默认配置")

        def generate(self) -> None:
            if self.generating:
                return
            try:
                config = self.collect_config()
                normalized = validate_config(config)
                output_value = self.output_dir.get().strip()
                if not output_value:
                    raise ToolError("请选择输出目录")
                output = Path(output_value).expanduser()
                key_path: Optional[Path] = None
                if self.key_mode.get() == "reuse":
                    key_value = self.key_bundle.get().strip()
                    if not key_value:
                        raise ToolError("续签模式必须选择 issuer_keys.json")
                    key_path = Path(key_value).expanduser()
                    load_key_bundle(key_path)
                prompt = (
                    f"将生成 {', '.join(partner.lower() + '.license' for partner in normalized['partners'])} "
                    f"和 pangus.cer。\n\n输出目录：{output}\n"
                    f"业务产品：{len(config['products'])}，最终产品：{len(normalized['products'])}\n"
                    f"设备编码：{len(normalized['device'].get('deviceIds', []))}\n\n"
                )
                if key_path is None:
                    prompt += "当前选择新密钥：部署时必须同时替换 pangus.cer 和全部 licence。\n"
                else:
                    prompt += "当前选择复用密钥：适合已有同一 issuer_keys.json 的续签。\n"
                prompt += "继续生成？"
                if not messagebox.askyesno("确认生成", prompt, parent=self.root):
                    return
            except Exception as exc:
                messagebox.showerror("配置校验失败", str(exc), parent=self.root)
                return

            self.generating = True
            self.generate_button.configure(state="disabled")
            self.status.set("正在生成并自检；新密钥模式需要生成两组 RSA 密钥，请稍候……")
            worker = threading.Thread(
                target=self.generate_worker,
                args=(config, output, key_path),
                daemon=True,
            )
            worker.start()
            self.root.after(120, self.poll_job)

        def generate_worker(
            self,
            config: Dict[str, Any],
            output: Path,
            key_path: Optional[Path],
        ) -> None:
            temporary = Path(tempfile.mkdtemp(prefix="mes-licence-gui-"))
            try:
                config_path = temporary / "license_config.json"
                write_text(config_path, json_text(config, pretty=True), "utf-8")
                manifest = build_output(config_path, output, key_path)
                self.job_queue.put(("ok", output.resolve(), manifest))
            except Exception as exc:
                self.job_queue.put(("error", exc))
            finally:
                shutil.rmtree(temporary, ignore_errors=True)

        def poll_job(self) -> None:
            try:
                result = self.job_queue.get_nowait()
            except queue.Empty:
                self.root.after(120, self.poll_job)
                return
            self.generating = False
            self.generate_button.configure(state="normal")
            if result[0] == "error":
                error = result[1]
                self.status.set("生成失败，未部署任何文件")
                messagebox.showerror("生成失败", str(error), parent=self.root)
                return
            output: Path = result[1]
            manifest: Dict[str, Any] = result[2]
            summary = manifest["licenceSummary"]
            files = manifest["deployFiles"]
            verification = manifest["verification"]
            all_verified = all(
                item.get("clientSign") is True and item.get("licensorSign") is True
                for item in verification
            )
            self.status.set(
                f"生成完成：{len(files)} 个部署文件；{summary['productCount']} 个产品；签名自检通过"
            )
            file_lines = "\n".join(
                f"- {item['name']}  ({item['size']} 字节)" for item in files
            )
            detail = (
                f"文件已生成并完成反向解密、clientSign 和 licensor sign 校验。\n\n"
                f"输出：{output}\n\n部署文件：\n{file_lines}\n\n"
                f"产品：{summary['productCount']}，用户：{summary['userTotalNum']}，"
                f"设备：{summary['deviceIdCount']}\n"
                f"自检：{'全部通过' if all_verified else '未全部通过'}\n\n"
                "只复制 deploy 目录中的文件；替换后重启应用。"
            )
            messagebox.showinfo("生成完成", detail, parent=self.root)

    root = tk.Tk()
    LicenseGeneratorGUI(root)
    root.mainloop()


def launch_single_gui_legacy() -> None:
    """Launch the single-license editor UI requested for IMS deployments."""
    try:
        import queue
        import threading
        import tkinter as tk
        from tkinter import filedialog, messagebox, simpledialog, ttk
    except ImportError as exc:
        raise ToolError("当前 Python 没有安装 Tkinter") from exc

    PERMANENT_END = "2999-12-31 23:59:59"

    class ProductEditorDialog:
        FIELDS = (
            ("productCode", "产品编码", 40),
            ("clientNum", "产线/客户端数", 24),
            ("userLimitNum", "用户上限", 24),
            ("startDate", "开始时间", 28),
            ("endDate", "结束时间", 28),
            ("productVersion", "产品版本", 24),
        )

        def __init__(
            self,
            parent: Any,
            product: Dict[str, Any],
            on_save: Any,
        ) -> None:
            self.product = dict(product)
            self.on_save = on_save
            self.window = tk.Toplevel(parent)
            self.window.title("编辑产品授权")
            self.window.resizable(False, False)
            self.window.transient(parent)
            self.window.grab_set()
            body = ttk.Frame(self.window, padding=16)
            body.grid(sticky="nsew")
            self.variables: Dict[str, Any] = {}
            for row, (name, label, width) in enumerate(self.FIELDS):
                ttk.Label(body, text=label + "：").grid(
                    row=row, column=0, sticky="e", padx=(0, 8), pady=5
                )
                variable = tk.StringVar(value=str(self.product.get(name, "")))
                self.variables[name] = variable
                ttk.Entry(body, textvariable=variable, width=width).grid(
                    row=row, column=1, sticky="w", pady=5
                )
            actions = ttk.Frame(body)
            actions.grid(row=len(self.FIELDS), column=0, columnspan=2, pady=(12, 0))
            ttk.Button(actions, text="保存", command=self.save).pack(side="left", padx=5)
            ttk.Button(actions, text="取消", command=self.window.destroy).pack(
                side="left", padx=5
            )
            self.window.bind("<Return>", lambda _event: self.save())
            self.window.bind("<Escape>", lambda _event: self.window.destroy())
            self.window.after(50, lambda: self.window.focus_force())

        def save(self) -> None:
            try:
                result = dict(self.product)
                code = self.variables["productCode"].get().strip().upper()
                if not code:
                    raise ToolError("产品编码不能为空")
                start_date = self.variables["startDate"].get().strip()
                end_date = self.variables["endDate"].get().strip()
                if parse_datetime(start_date, "开始时间") >= parse_datetime(
                    end_date, "结束时间"
                ):
                    raise ToolError("开始时间必须早于结束时间")
                result.update(
                    {
                        "productCode": code,
                        "clientNum": get_int(
                            self.variables["clientNum"].get(), "产线/客户端数", 0
                        ),
                        "userLimitNum": get_int(
                            self.variables["userLimitNum"].get(), "用户上限", 0
                        ),
                        "startDate": start_date,
                        "endDate": end_date,
                        "productVersion": self.variables["productVersion"].get().strip()
                        or "3",
                    }
                )
                self.on_save(result)
                self.window.destroy()
            except ToolError as exc:
                messagebox.showerror("产品配置错误", str(exc), parent=self.window)

    class ImsLicenseEditor:
        def __init__(self, root: Any) -> None:
            self.root = root
            self.base_dir = Path(__file__).resolve().parent
            self.root.title("IMS License 编辑器 v2")
            self.root.geometry("1060x780")
            self.root.minsize(940, 650)

            self.license_path = tk.StringVar(value="")
            self.key_path = tk.StringVar(value="")
            self.customer = tk.StringVar(value="")
            self.client_mac = tk.StringVar(value="")
            self.start_date = tk.StringVar(value="")
            self.end_date = tk.StringVar(value="")
            self.user_total = tk.StringVar(value="")
            self.file_status = tk.StringVar(value="请选择 License 并加载")
            self.product_summary = tk.StringVar(value="0 个产品")

            self.document: Optional[Dict[str, Any]] = None
            self.products: List[Dict[str, Any]] = []
            self.device: Dict[str, Any] = {}
            self.cer_path: Optional[Path] = None
            self.root_key: Optional[Dict[str, int]] = None
            self.client_key: Optional[Dict[str, int]] = None
            self.licensor_name: Optional[str] = None
            self.key_source = ""
            self.job_queue: Any = queue.Queue()
            self.busy = False

            self.setup_style()
            self.setup_ui()
            self.root.after(120, self.auto_load_reference)

        def setup_style(self) -> None:
            style = ttk.Style(self.root)
            for theme in ("vista", "xpnative", "clam"):
                if theme in style.theme_names():
                    try:
                        style.theme_use(theme)
                        break
                    except tk.TclError:
                        pass
            style.configure("Treeview", rowheight=24)
            style.configure("Treeview.Heading", anchor="center")
            style.configure("Status.TLabel", foreground="#737373")
            style.configure("Primary.TButton", padding=(12, 5))

        def setup_ui(self) -> None:
            outer = ttk.Frame(self.root, padding=(10, 8, 10, 8))
            outer.pack(fill="both", expand=True)

            files = ttk.LabelFrame(outer, text="文件加载", padding=(10, 9))
            files.pack(fill="x", pady=(0, 9))
            files.columnconfigure(1, weight=1)
            ttk.Label(files, text="License:").grid(row=0, column=0, sticky="e", pady=4)
            self.license_combo = ttk.Combobox(
                files, textvariable=self.license_path, state="normal"
            )
            self.license_combo.grid(row=0, column=1, sticky="ew", padx=8, pady=4)
            ttk.Button(files, text="浏览", width=10, command=self.browse_license).grid(
                row=0, column=2, padx=(0, 4), pady=4
            )

            ttk.Label(files, text="签发私钥:").grid(row=1, column=0, sticky="e", pady=4)
            self.key_combo = ttk.Combobox(
                files, textvariable=self.key_path, state="normal"
            )
            self.key_combo.grid(row=1, column=1, sticky="ew", padx=8, pady=4)
            ttk.Button(files, text="浏览", width=10, command=self.browse_key).grid(
                row=1, column=2, padx=(0, 4), pady=4
            )

            file_actions = ttk.Frame(files)
            file_actions.grid(row=2, column=1, sticky="w", pady=(5, 3))
            self.load_license_button = ttk.Button(
                file_actions, text="加载 License", command=self.load_license
            )
            self.load_license_button.pack(side="left", padx=(85, 5))
            self.load_key_button = ttk.Button(
                file_actions, text="加载签发私钥", command=self.load_signing_key
            )
            self.load_key_button.pack(side="left", padx=5)
            self.new_key_button = ttk.Button(
                file_actions, text="生成新密钥对", command=self.generate_new_keys
            )
            self.new_key_button.pack(side="left", padx=5)
            ttk.Label(files, textvariable=self.file_status, style="Status.TLabel").grid(
                row=3, column=1, columnspan=2, sticky="w", pady=(3, 0)
            )

            customer = ttk.LabelFrame(outer, text="客户信息", padding=(10, 9))
            customer.pack(fill="x", pady=(0, 9))
            customer.columnconfigure(1, weight=1)
            customer.columnconfigure(3, weight=1)
            customer.columnconfigure(5, weight=1)
            ttk.Label(customer, text="客户:").grid(row=0, column=0, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.customer, width=20).grid(
                row=0, column=1, sticky="ew", padx=(5, 10), pady=4
            )
            ttk.Label(customer, text="MAC:").grid(row=0, column=2, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.client_mac, width=24).grid(
                row=0, column=3, sticky="ew", padx=(5, 10), pady=4
            )
            ttk.Label(customer, text="开始:").grid(row=0, column=4, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.start_date, width=25).grid(
                row=0, column=5, sticky="ew", padx=5, pady=4
            )

            ttk.Label(customer, text="结束:").grid(row=1, column=0, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.end_date, width=20).grid(
                row=1, column=1, sticky="ew", padx=(5, 10), pady=4
            )
            ttk.Label(customer, text="用户总数:").grid(row=1, column=2, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.user_total, width=10).grid(
                row=1, column=3, sticky="w", padx=(5, 10), pady=4
            )
            quick = ttk.Frame(customer)
            quick.grid(row=1, column=4, columnspan=2, sticky="w", pady=4)
            ttk.Button(
                quick, text="全部9999", width=10, command=lambda: self.set_all_clients(9999)
            ).pack(side="left", padx=(0, 5))
            ttk.Button(
                quick, text="全部0", width=10, command=lambda: self.set_all_clients(0)
            ).pack(side="left", padx=5)
            ttk.Button(
                quick, text="永久有效", width=10, command=self.set_permanent
            ).pack(side="left", padx=5)

            products_frame = ttk.LabelFrame(
                outer,
                text="产品授权列表（双击编辑 / 选中后点“编辑选中”）",
                padding=(10, 8),
            )
            products_frame.pack(fill="both", expand=True)
            table = ttk.Frame(products_frame)
            table.pack(fill="both", expand=True)
            columns = ("code", "client", "users", "end")
            self.product_tree = ttk.Treeview(
                table,
                columns=columns,
                show="headings",
                selectmode="extended",
            )
            headings = {
                "code": "产品编码",
                "client": "产线/客户端数",
                "users": "用户上限",
                "end": "结束时间",
            }
            widths = {"code": 360, "client": 180, "users": 170, "end": 245}
            for column in columns:
                self.product_tree.heading(column, text=headings[column])
                self.product_tree.column(
                    column,
                    width=widths[column],
                    minwidth=90,
                    anchor="w" if column == "code" else "center",
                )
            vertical = ttk.Scrollbar(
                table, orient="vertical", command=self.product_tree.yview
            )
            horizontal = ttk.Scrollbar(
                table, orient="horizontal", command=self.product_tree.xview
            )
            self.product_tree.configure(
                yscrollcommand=vertical.set, xscrollcommand=horizontal.set
            )
            self.product_tree.grid(row=0, column=0, sticky="nsew")
            vertical.grid(row=0, column=1, sticky="ns")
            horizontal.grid(row=1, column=0, sticky="ew")
            table.rowconfigure(0, weight=1)
            table.columnconfigure(0, weight=1)
            self.product_tree.bind("<Double-1>", self.on_double_click)

            actions = ttk.Frame(products_frame)
            actions.pack(fill="x", pady=(8, 0))
            ttk.Button(actions, text="编辑选中产品", command=self.edit_selected_product).pack(
                side="left", padx=(0, 5)
            )
            ttk.Button(
                actions,
                text="编辑选中客户端数",
                command=lambda: self.bulk_edit_integer("clientNum", "产线/客户端数"),
            ).pack(side="left", padx=5)
            ttk.Button(
                actions,
                text="编辑选中用户上限",
                command=lambda: self.bulk_edit_integer("userLimitNum", "用户上限"),
            ).pack(side="left", padx=5)
            ttk.Button(
                actions,
                text="编辑选中结束时间",
                command=self.bulk_edit_end_date,
            ).pack(side="left", padx=5)
            ttk.Label(actions, textvariable=self.product_summary).pack(
                side="left", padx=12
            )
            self.generate_button = ttk.Button(
                actions,
                text="生成授权文件",
                style="Primary.TButton",
                command=self.generate_output,
            )
            self.generate_button.pack(side="right")

        def set_busy(self, value: bool, status: Optional[str] = None) -> None:
            self.busy = value
            state = "disabled" if value else "normal"
            for button in (
                self.load_license_button,
                self.load_key_button,
                self.new_key_button,
                self.generate_button,
            ):
                button.configure(state=state)
            if status:
                self.file_status.set(status)
            self.root.configure(cursor="watch" if value else "")

        def remember_path(self, combo: Any, value: str) -> None:
            current = list(combo.cget("values"))
            if value in current:
                current.remove(value)
            combo.configure(values=[value] + current[:9])

        def browse_license(self) -> None:
            path = filedialog.askopenfilename(
                title="选择 License 文件",
                filetypes=(("License", "*.license"), ("所有文件", "*")),
            )
            if path:
                self.license_path.set(path)
                self.remember_path(self.license_combo, path)

        def browse_key(self) -> None:
            path = filedialog.askopenfilename(
                title="选择签发私钥或 issuer_keys.json",
                filetypes=(
                    ("签发密钥", "*.json *.key *.pem"),
                    ("JSON", "*.json"),
                    ("Key", "*.key"),
                    ("所有文件", "*"),
                ),
            )
            if path:
                self.key_path.set(path)
                self.remember_path(self.key_combo, path)

        def candidate_cer_paths(self, license_file: Path) -> List[Path]:
            candidates: List[Path] = []
            if self.cer_path is not None:
                candidates.append(self.cer_path)
            candidates.extend(
                (
                    license_file.parent / "pangus.cer",
                    self.base_dir / "pangus.cer",
                    self.base_dir / "reference" / "pangus.cer",
                )
            )
            result: List[Path] = []
            seen = set()
            for path in candidates:
                resolved = str(path.resolve())
                if resolved not in seen and path.is_file():
                    seen.add(resolved)
                    result.append(path)
            return result

        def decode_with_cer(self, license_file: Path, silent: bool) -> Dict[str, Any]:
            errors: List[str] = []
            for cer in self.candidate_cer_paths(license_file):
                for encoding in ("UTF-8", "GB18030"):
                    try:
                        document = decode_license_document(cer, license_file, encoding)
                        self.cer_path = cer.resolve()
                        return document
                    except ToolError as exc:
                        errors.append(f"{cer.name}/{encoding}: {exc}")
            if silent:
                raise ToolError("没有找到能解开当前 License 的 pangus.cer")
            cer_value = filedialog.askopenfilename(
                title="选择与当前 License 匹配的 pangus.cer",
                filetypes=(("CER", "*.cer"), ("所有文件", "*")),
            )
            if not cer_value:
                raise ToolError("已取消选择 pangus.cer")
            cer = Path(cer_value)
            for encoding in ("UTF-8", "GB18030"):
                try:
                    document = decode_license_document(cer, license_file, encoding)
                    self.cer_path = cer.resolve()
                    return document
                except ToolError as exc:
                    errors.append(f"{cer.name}/{encoding}: {exc}")
            detail = errors[-1] if errors else "未知错误"
            raise ToolError("所选 pangus.cer 与当前 License 不匹配：" + detail)

        def load_license(self, silent: bool = False) -> None:
            if self.busy:
                return
            try:
                value = self.license_path.get().strip()
                if not value:
                    raise ToolError("请先选择 License 文件")
                license_file = Path(value).expanduser()
                if not license_file.is_file():
                    raise ToolError(f"License 文件不存在: {license_file}")
                document = self.decode_with_cer(license_file, silent)
                self.document = document
                self.products = [dict(item) for item in document["products"]]
                self.device = dict(document["device"])
                data = document["data"]
                self.customer.set(str(data.get("clientName", "")))
                self.client_mac.set(str(data.get("clientMac", "")))
                self.start_date.set(str(data.get("startDate", "")))
                self.end_date.set(str(data.get("endDate", "")))
                self.user_total.set(str(document["userTotalNum"]))
                self.license_path.set(str(license_file.resolve()))
                self.remember_path(self.license_combo, str(license_file.resolve()))
                self.refresh_products()
                if self.root_key is not None:
                    root_matches = public_keys_equal(
                        public_key_part(self.root_key), document["rootPublic"]
                    )
                    client_matches = self.client_key is not None and public_keys_equal(
                        public_key_part(self.client_key), document["clientPublic"]
                    )
                    if not root_matches or not client_matches:
                        self.clear_key_material()
                self.file_status.set(
                    f"解密公钥: {self.cer_path.name if self.cer_path else 'pangus.cer'} | "
                    f"License: {license_file.name} ({len(self.products)}个产品) | "
                    f"根指纹: {document['rootFingerprint']}"
                )
            except Exception as exc:
                if silent:
                    self.file_status.set("自动加载失败，请手工选择 License 和 pangus.cer")
                else:
                    messagebox.showerror("加载 License 失败", str(exc), parent=self.root)

        def auto_load_reference(self) -> None:
            reference_license = self.base_dir / "reference" / "ims.license"
            reference_cer = self.base_dir / "reference" / "pangus.cer"
            if reference_license.is_file() and reference_cer.is_file():
                self.cer_path = reference_cer
                self.license_path.set(str(reference_license))
                self.load_license(silent=True)

        def clear_key_material(self) -> None:
            self.root_key = None
            self.client_key = None
            self.licensor_name = None
            self.key_source = ""
            self.key_path.set("")

        def load_signing_key(self) -> None:
            if self.busy:
                return
            try:
                value = self.key_path.get().strip()
                if not value:
                    raise ToolError("请先选择签发私钥或 issuer_keys.json")
                path = Path(value).expanduser()
                root_key, client_key, licensor_name = load_issuer_material(path)
                if self.document is not None:
                    if not public_keys_equal(
                        public_key_part(root_key), self.document["rootPublic"]
                    ):
                        raise ToolError(
                            "该根私钥与当前 License 的 pangus.cer 不匹配。为避免混用，已拒绝加载"
                        )
                    if client_key is not None and not public_keys_equal(
                        public_key_part(client_key), self.document["clientPublic"]
                    ):
                        raise ToolError(
                            "该客户私钥不属于当前 License。两份独立授权不能共用此密钥包"
                        )
                if client_key is None:
                    entered = simpledialog.askstring(
                        "签发信息",
                        "当前文件只有根私钥，将新建客户签名密钥。\n"
                        "请输入服务器 ims.properties 中完全一致的 licensor.name：",
                        parent=self.root,
                    )
                    if entered is None or not entered.strip():
                        raise ToolError("未填写 licensor.name，已取消加载")
                    licensor_name = entered.strip()
                    client_key = generate_rsa_key()
                self.root_key = root_key
                self.client_key = client_key
                self.licensor_name = licensor_name
                self.key_source = str(path.resolve())
                self.key_path.set(str(path.resolve()))
                self.remember_path(self.key_combo, str(path.resolve()))
                mode = (
                    "与当前 License 完全匹配"
                    if self.document is not None
                    and public_keys_equal(
                        public_key_part(client_key), self.document["clientPublic"]
                    )
                    else "已加载根密钥并新建客户密钥"
                )
                self.file_status.set(
                    f"签发私钥已加载：{path.name} | {mode} | "
                    f"根指纹: {public_key_fingerprint(public_key_part(root_key))}"
                )
            except Exception as exc:
                messagebox.showerror("加载签发私钥失败", str(exc), parent=self.root)

        def generate_new_keys(self) -> None:
            if self.busy:
                return
            if self.document is None:
                messagebox.showerror("无法生成", "请先加载本次要编辑的 License", parent=self.root)
                return
            entered = simpledialog.askstring(
                "签发信息",
                "请输入服务器 ims.properties 中完全一致的 licensor.name：",
                initialvalue=self.licensor_name or "",
                parent=self.root,
            )
            if entered is None or not entered.strip():
                return
            if not messagebox.askyesno(
                "确认生成新密钥",
                "新密钥会建立新的信任根。生成授权后必须同时部署新的 pangus.cer "
                "和当前这一个 licence。\n\n是否继续？",
                parent=self.root,
            ):
                return
            self.set_busy(True, "正在生成两组 1024 位 RSA 密钥，请稍候...")

            def worker() -> None:
                try:
                    self.job_queue.put(
                        ("new_keys_ok", generate_rsa_key(), generate_rsa_key(), entered.strip())
                    )
                except Exception as exc:
                    self.job_queue.put(("error", exc))

            threading.Thread(target=worker, daemon=True).start()
            self.root.after(100, self.poll_job)

        def refresh_products(self, selected: Optional[Sequence[int]] = None) -> None:
            self.product_tree.delete(*self.product_tree.get_children())
            for index, product in enumerate(self.products):
                self.product_tree.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(
                        product.get("productCode", ""),
                        product.get("clientNum", 0),
                        product.get("userLimitNum", self.user_total.get()),
                        product.get("endDate", self.end_date.get()),
                    ),
                )
            self.product_summary.set(f"{len(self.products)} 个产品")
            if selected:
                existing = set(self.product_tree.get_children())
                ids = [str(index) for index in selected if str(index) in existing]
                if ids:
                    self.product_tree.selection_set(ids)
                    self.product_tree.see(ids[0])

        def selected_indices(self, require_one: bool = False) -> List[int]:
            values = sorted(int(item) for item in self.product_tree.selection())
            if not values:
                raise ToolError("请先选择产品")
            if require_one and len(values) != 1:
                raise ToolError("编辑完整产品时只能选择一行")
            return values

        def on_double_click(self, event: Any) -> None:
            row = self.product_tree.identify_row(event.y)
            if row:
                self.product_tree.selection_set(row)
                self.edit_selected_product()

        def edit_selected_product(self) -> None:
            try:
                index = self.selected_indices(require_one=True)[0]
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return

            def save(product: Dict[str, Any]) -> None:
                new_code = str(product.get("productCode", "")).upper()
                for other_index, other in enumerate(self.products):
                    if other_index != index and str(other.get("productCode", "")).upper() == new_code:
                        messagebox.showerror(
                            "产品配置错误", f"产品编码重复: {new_code}", parent=self.root
                        )
                        return
                self.products[index] = product
                self.refresh_products([index])

            ProductEditorDialog(self.root, self.products[index], save)

        def bulk_edit_integer(self, field: str, label: str) -> None:
            try:
                indices = self.selected_indices()
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return
            current = self.products[indices[0]].get(field, 0)
            value = simpledialog.askinteger(
                "批量编辑",
                f"把选中的 {len(indices)} 个产品的{label}修改为：",
                initialvalue=get_int(current, label, 0),
                minvalue=0,
                parent=self.root,
            )
            if value is None:
                return
            for index in indices:
                self.products[index][field] = value
            self.refresh_products(indices)

        def bulk_edit_end_date(self) -> None:
            try:
                indices = self.selected_indices()
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return
            value = simpledialog.askstring(
                "批量编辑",
                f"把选中的 {len(indices)} 个产品结束时间修改为：",
                initialvalue=str(self.products[indices[0]].get("endDate", "")),
                parent=self.root,
            )
            if value is None:
                return
            try:
                end_value = value.strip()
                parse_datetime(end_value, "结束时间")
                for index in indices:
                    start_value = str(self.products[index].get("startDate", ""))
                    if parse_datetime(start_value, "开始时间") >= parse_datetime(
                        end_value, "结束时间"
                    ):
                        raise ToolError(
                            f"{self.products[index].get('productCode')} 的结束时间不晚于开始时间"
                        )
                for index in indices:
                    self.products[index]["endDate"] = end_value
                self.refresh_products(indices)
            except ToolError as exc:
                messagebox.showerror("时间格式错误", str(exc), parent=self.root)

        def set_all_clients(self, value: int) -> None:
            if not self.products:
                messagebox.showinfo("提示", "请先加载 License", parent=self.root)
                return
            for product in self.products:
                product["clientNum"] = value
            self.refresh_products()
            self.file_status.set(f"已把全部 {len(self.products)} 个产品的产线/客户端数设为 {value}")

        def set_permanent(self) -> None:
            if not self.products:
                messagebox.showinfo("提示", "请先加载 License", parent=self.root)
                return
            self.end_date.set(PERMANENT_END)
            for product in self.products:
                product["endDate"] = PERMANENT_END
            self.refresh_products()
            self.file_status.set(f"客户和全部产品结束时间已设为 {PERMANENT_END}")

        def collect_edited_values(
            self,
        ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any], int]:
            if self.document is None:
                raise ToolError("请先加载 License")
            partner = self.customer.get().strip().upper()
            if not re.fullmatch(r"[A-Z0-9_-]+", partner):
                raise ToolError("客户编码只能包含字母、数字、下划线和短横线")
            macs = normalize_macs(self.client_mac.get())
            start_value = self.start_date.get().strip()
            end_value = self.end_date.get().strip()
            if parse_datetime(start_value, "客户开始时间") >= parse_datetime(
                end_value, "客户结束时间"
            ):
                raise ToolError("客户开始时间必须早于结束时间")
            user_total = get_int(self.user_total.get(), "用户总数", 1)
            products = normalize_editor_products(
                self.products, start_value, end_value, user_total
            )
            data = dict(self.document["data"])
            data.update(
                {
                    "clientName": partner,
                    "clientMac": ":".join(macs),
                    "startDate": start_value,
                    "endDate": end_value,
                }
            )
            return data, products, dict(self.device), user_total

        def generate_output(self) -> None:
            if self.busy:
                return
            try:
                if self.root_key is None or self.client_key is None:
                    raise ToolError("请先加载与当前 License 匹配的签发私钥，或生成新密钥对")
                data, products, device, user_total = self.collect_edited_values()
                root_dir_value = filedialog.askdirectory(title="选择生成文件保存位置")
                if not root_dir_value:
                    return
                stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
                output_dir = Path(root_dir_value) / f"{data['clientName']}_License_{stamp}"
                root_changed = not public_keys_equal(
                    public_key_part(self.root_key), self.document["rootPublic"]
                )
                client_changed = not public_keys_equal(
                    public_key_part(self.client_key), self.document["clientPublic"]
                )
                if client_changed and not str(self.licensor_name or "").strip():
                    raise ToolError("新客户密钥模式必须填写 licensor.name")
                key_message = (
                    "当前为新密钥：部署时必须同时替换 pangus.cer。"
                    if root_changed or client_changed
                    else "当前密钥与源 License 完全匹配。"
                )
                if not messagebox.askyesno(
                    "确认生成",
                    f"本次只生成 {str(data['clientName']).lower()}.license 和 pangus.cer，"
                    "不会生成或合并另一份 Licence。\n\n"
                    f"产品：{len(products)}\n用户总数：{user_total}\n"
                    f"输出目录：{output_dir}\n\n{key_message}\n\n继续生成？",
                    parent=self.root,
                ):
                    return
            except Exception as exc:
                messagebox.showerror("无法生成", str(exc), parent=self.root)
                return

            self.set_busy(True, "正在生成并反向解密自检，请稍候...")

            def worker() -> None:
                try:
                    manifest = build_edited_output(
                        output_dir,
                        self.document,
                        data,
                        products,
                        device,
                        user_total,
                        self.root_key,
                        self.client_key,
                        self.licensor_name,
                    )
                    self.job_queue.put(("build_ok", output_dir.resolve(), manifest))
                except Exception as exc:
                    self.job_queue.put(("error", exc))

            threading.Thread(target=worker, daemon=True).start()
            self.root.after(100, self.poll_job)

        def poll_job(self) -> None:
            try:
                result = self.job_queue.get_nowait()
            except queue.Empty:
                self.root.after(100, self.poll_job)
                return
            self.set_busy(False)
            if result[0] == "error":
                self.file_status.set("操作失败，未部署任何文件")
                messagebox.showerror("操作失败", str(result[1]), parent=self.root)
                return
            if result[0] == "new_keys_ok":
                self.root_key = result[1]
                self.client_key = result[2]
                self.licensor_name = result[3]
                self.key_source = "new"
                self.key_path.set("本次新生成的 issuer_keys.json（生成文件时保存）")
                self.file_status.set(
                    "新密钥对已生成 | 根指纹: "
                    + public_key_fingerprint(public_key_part(self.root_key))
                )
                return
            output_dir: Path = result[1]
            manifest: Dict[str, Any] = result[2]
            files = manifest["deployFiles"]
            file_lines = "\n".join(
                f"- {item['name']} ({item['size']} 字节)" for item in files
            )
            self.file_status.set(
                f"生成完成：{manifest['partner']} | {manifest['productCount']} 个产品 | 自检通过"
            )
            messagebox.showinfo(
                "生成完成",
                "已完成反向解密和签名自检。\n\n"
                f"输出目录：{output_dir}\n\n部署文件：\n{file_lines}\n\n"
                "只复制 deploy 目录中的文件；private 目录只能离线保存。",
                parent=self.root,
            )

    root = tk.Tk()
    ImsLicenseEditor(root)
    root.mainloop()


def launch_gui() -> None:
    """Launch the final editor for one shared IMS/PGPG server configuration."""
    try:
        import queue
        import threading
        import tkinter as tk
        from tkinter import filedialog, messagebox, simpledialog, ttk
    except ImportError as exc:
        raise ToolError("当前 Python 没有安装 Tkinter") from exc

    DEFAULT_LICENSOR_NAME = "www.pangus-ims.com"
    PERMANENT_END = "2999-12-31 23:59:59"

    class ProductDialog:
        def __init__(
            self,
            parent: Any,
            product: Dict[str, Any],
            on_save: Any,
        ) -> None:
            self.original = dict(product)
            self.on_save = on_save
            self.window = tk.Toplevel(parent)
            self.window.title("编辑产品完整授权字段")
            self.window.geometry("820x760")
            self.window.minsize(700, 650)
            self.window.resizable(True, True)
            self.window.transient(parent)
            self.window.grab_set()
            body = ttk.Frame(self.window, padding=16)
            body.pack(fill="both", expand=True)
            body.columnconfigure(1, weight=1)
            body.rowconfigure(12, weight=1)
            self.variables: Dict[str, Any] = {}
            product_code = tk.StringVar(value=str(product.get("productCode", "")))
            self.variables["productCode"] = product_code
            ttk.Label(body, text="产品编码（productCode）：").grid(
                row=0, column=0, sticky="e", padx=(0, 8), pady=4
            )
            ttk.Entry(body, textvariable=product_code, width=52).grid(
                row=0, column=1, sticky="ew", pady=4
            )
            self.role_value = tk.StringVar(value=client_num_role(product_code.get()))
            ttk.Label(body, text="数量用途：").grid(
                row=1, column=0, sticky="e", padx=(0, 8), pady=4
            )
            ttk.Label(body, textvariable=self.role_value, anchor="w").grid(
                row=1, column=1, sticky="ew", pady=4
            )
            product_code.trace_add(
                "write",
                lambda *_args: self.role_value.set(client_num_role(product_code.get())),
            )
            definitions = (
                ("clientNum", "授权数量（clientNum）"),
                ("userLimitNum", "用户上限（userLimitNum）"),
                ("startDate", "开始时间（startDate）"),
                ("endDate", "结束时间（endDate）"),
                ("productVersion", "产品版本（productVersion）"),
                ("totalAmount", "总量（totalAmount）"),
                ("amountPreGroup", "每组数量（amountPreGroup）"),
                ("recordPreGroup", "每组记录数（recordPreGroup）"),
            )
            for row, (name, label) in enumerate(definitions, 2):
                ttk.Label(body, text=label + "：").grid(
                    row=row, column=0, sticky="e", padx=(0, 8), pady=4
                )
                variable = tk.StringVar(value=str(product.get(name, "")))
                self.variables[name] = variable
                ttk.Entry(body, textvariable=variable, width=52).grid(
                    row=row, column=1, sticky="ew", pady=4
                )
            ttk.Label(
                body,
                text="产品明细（productDetailLicenses）JSON 数组：",
            ).grid(row=10, column=0, columnspan=2, sticky="w", pady=(8, 4))
            detail_frame = ttk.Frame(body)
            detail_frame.grid(row=12, column=0, columnspan=2, sticky="nsew")
            detail_frame.rowconfigure(0, weight=1)
            detail_frame.columnconfigure(0, weight=1)
            self.details_editor = tk.Text(detail_frame, height=8, wrap="none", undo=True)
            detail_scroll_y = ttk.Scrollbar(
                detail_frame, orient="vertical", command=self.details_editor.yview
            )
            detail_scroll_x = ttk.Scrollbar(
                detail_frame, orient="horizontal", command=self.details_editor.xview
            )
            self.details_editor.configure(
                yscrollcommand=detail_scroll_y.set,
                xscrollcommand=detail_scroll_x.set,
            )
            self.details_editor.grid(row=0, column=0, sticky="nsew")
            detail_scroll_y.grid(row=0, column=1, sticky="ns")
            detail_scroll_x.grid(row=1, column=0, sticky="ew")
            self.details_editor.insert(
                "1.0",
                json_text(product.get("productDetailLicenses", []), pretty=True),
            )
            ttk.Label(
                body,
                text="以上是源 ProductLicenseDto 的全部配置字段；其他未知扩展字段也会保留原值。",
            ).grid(row=13, column=0, columnspan=2, sticky="w", pady=(8, 0))
            actions = ttk.Frame(body)
            actions.grid(row=14, column=0, columnspan=2, pady=(12, 0))
            ttk.Button(actions, text="保存", command=self.save).pack(side="left", padx=5)
            ttk.Button(actions, text="取消", command=self.window.destroy).pack(
                side="left", padx=5
            )
            ttk.Label(actions, text="Ctrl+S 保存").pack(side="left", padx=12)
            self.window.bind("<Control-s>", lambda _event: self.save())
            self.window.bind("<Escape>", lambda _event: self.window.destroy())
            self.window.after(50, lambda: self.window.focus_force())

        def save(self) -> None:
            try:
                result = dict(self.original)
                product_code = self.variables["productCode"].get().strip().upper()
                if not re.fullmatch(r"[A-Z0-9_-]+", product_code):
                    raise ToolError("产品编码只能包含字母、数字、下划线和短横线")
                start_date = self.variables["startDate"].get().strip()
                end_date = self.variables["endDate"].get().strip()
                if parse_datetime(start_date, "开始时间") >= parse_datetime(
                    end_date, "结束时间"
                ):
                    raise ToolError("开始时间必须早于结束时间")
                try:
                    details = json.loads(self.details_editor.get("1.0", "end-1c"))
                except json.JSONDecodeError as exc:
                    raise ToolError(f"productDetailLicenses JSON 无效: {exc}") from exc
                if not isinstance(details, list):
                    raise ToolError("productDetailLicenses 必须是 JSON 数组")
                result.update(
                    {
                        "productCode": product_code,
                        "clientNum": get_int(
                            self.variables["clientNum"].get(),
                            f"{client_num_role(product_code)}（clientNum）",
                            0,
                        ),
                        "userLimitNum": get_int(
                            self.variables["userLimitNum"].get(), "用户上限", 0
                        ),
                        "startDate": start_date,
                        "endDate": end_date,
                        "productVersion": self.variables["productVersion"].get().strip()
                        or str(self.original.get("productVersion", "3")),
                        "totalAmount": get_int(
                            self.variables["totalAmount"].get(), "totalAmount"
                        ),
                        "amountPreGroup": get_int(
                            self.variables["amountPreGroup"].get(),
                            "amountPreGroup",
                            0,
                        ),
                        "recordPreGroup": get_int(
                            self.variables["recordPreGroup"].get(),
                            "recordPreGroup",
                            0,
                        ),
                        "productDetailLicenses": details,
                    }
                )
                self.on_save(result)
                self.window.destroy()
            except ToolError as exc:
                messagebox.showerror("产品配置错误", str(exc), parent=self.window)

    class DualLicenseEditor:
        def __init__(self, root: Any) -> None:
            self.root = root
            self.base_dir = Path(__file__).resolve().parent
            self.root.title("IMS / PGPG License 编辑器 v4.2（全字段 / 双证书安全模式）")
            self.root.geometry("1220x820")
            self.root.minsize(980, 700)

            self.guard_cer_path = tk.StringVar(value="")
            self.cer_path = tk.StringVar(value="")
            self.ims_path = tk.StringVar(value="")
            self.pgpg_path = tk.StringVar(value="")
            self.properties_path = tk.StringVar(value="")
            self.key_path = tk.StringVar(value="")
            self.client_name = tk.StringVar(value="IMS / PGPG")
            self.client_mac = tk.StringVar(value="")
            self.start_date = tk.StringVar(value="")
            self.end_date = tk.StringVar(value="")
            self.user_total = tk.StringVar(value="")
            self.status = tk.StringVar(
                value="请选择服务器原 pangus.cer、ims.license、pgpg.license 和 configprod/ims.properties"
            )
            self.product_summary = tk.StringVar(value="0 个产品")

            self.ims_document: Optional[Dict[str, Any]] = None
            self.pgpg_document: Optional[Dict[str, Any]] = None
            self.common_data: Dict[str, Any] = {}
            self.products: List[Dict[str, Any]] = []
            self.device: Dict[str, Any] = {}
            self.properties_values: Dict[str, str] = {}
            self.licensor_name = DEFAULT_LICENSOR_NAME
            self.root_key: Optional[Dict[str, int]] = None
            self.client_key: Optional[Dict[str, int]] = None
            self.key_source = ""
            self.busy = False
            self.job_queue: Any = queue.Queue()

            self.setup_style()
            self.setup_ui()
            self.root.after(120, self.auto_load_reference)

        def setup_style(self) -> None:
            style = ttk.Style(self.root)
            for theme in ("vista", "xpnative", "clam"):
                if theme in style.theme_names():
                    try:
                        style.theme_use(theme)
                        break
                    except tk.TclError:
                        pass
            style.configure("Treeview", rowheight=23)
            style.configure("Treeview.Heading", anchor="center")
            style.configure("Status.TLabel", foreground="#737373")
            style.configure("Primary.TButton", padding=(12, 5))

        def setup_ui(self) -> None:
            outer = ttk.Frame(self.root, padding=(10, 8, 10, 8))
            outer.pack(fill="both", expand=True)

            files = ttk.LabelFrame(outer, text="文件加载", padding=(10, 8))
            files.pack(fill="x", pady=(0, 8))
            files.columnconfigure(1, weight=1)
            rows = (
                ("启动保护 CER:", self.guard_cer_path, "guard_cer"),
                ("License 解密 CER:", self.cer_path, "cer"),
                ("IMS License:", self.ims_path, "ims"),
                ("PGPG License:", self.pgpg_path, "pgpg"),
                ("ims.properties:", self.properties_path, "properties"),
                ("签发私钥:", self.key_path, "key"),
            )
            self.path_entries: Dict[str, Any] = {}
            for row, (label, variable, kind) in enumerate(rows):
                ttk.Label(files, text=label).grid(row=row, column=0, sticky="e", pady=3)
                combo = ttk.Combobox(files, textvariable=variable, state="normal")
                combo.grid(row=row, column=1, sticky="ew", padx=8, pady=3)
                self.path_entries[kind] = combo
                ttk.Button(
                    files,
                    text="浏览",
                    width=10,
                    command=lambda current_kind=kind: self.browse_path(current_kind),
                ).grid(row=row, column=2, padx=(0, 4), pady=3)

            file_actions = ttk.Frame(files)
            file_actions.grid(row=6, column=1, sticky="w", pady=(5, 2))
            self.load_button = ttk.Button(
                file_actions, text="加载服务器文件", command=self.load_trio
            )
            self.load_button.pack(side="left", padx=(50, 5))
            self.load_key_button = ttk.Button(
                file_actions, text="加载签发私钥", command=self.load_signing_key
            )
            self.load_key_button.pack(side="left", padx=5)
            self.new_key_button = ttk.Button(
                file_actions, text="生成新密钥对", command=self.generate_new_keys
            )
            self.new_key_button.pack(side="left", padx=5)
            ttk.Label(
                files,
                textvariable=self.status,
                style="Status.TLabel",
                wraplength=860,
            ).grid(row=7, column=1, columnspan=2, sticky="w", pady=(3, 0))

            customer = ttk.LabelFrame(outer, text="公共客户配置", padding=(10, 8))
            customer.pack(fill="x", pady=(0, 8))
            customer.columnconfigure(1, weight=1)
            customer.columnconfigure(3, weight=1)
            customer.columnconfigure(5, weight=1)
            ttk.Label(customer, text="客户:").grid(row=0, column=0, sticky="e", pady=4)
            ttk.Entry(
                customer,
                textvariable=self.client_name,
                width=18,
                state="readonly",
            ).grid(row=0, column=1, sticky="ew", padx=(5, 10), pady=4)
            ttk.Label(customer, text="MAC:").grid(row=0, column=2, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.client_mac, width=24).grid(
                row=0, column=3, sticky="ew", padx=(5, 10), pady=4
            )
            ttk.Label(customer, text="开始:").grid(row=0, column=4, sticky="e", pady=4)
            ttk.Entry(customer, textvariable=self.start_date, width=25).grid(
                row=0, column=5, sticky="ew", padx=5, pady=4
            )

            ttk.Label(customer, text="结束:").grid(row=1, column=0, sticky="e", pady=4)
            self.end_date_entry = ttk.Entry(
                customer, textvariable=self.end_date, width=20
            )
            self.end_date_entry.grid(
                row=1, column=1, sticky="ew", padx=(5, 10), pady=4
            )
            ttk.Label(customer, text="用户总数:").grid(row=1, column=2, sticky="e", pady=4)
            self.user_total_entry = ttk.Entry(
                customer, textvariable=self.user_total, width=10
            )
            self.user_total_entry.grid(
                row=1, column=3, sticky="w", padx=(5, 10), pady=4
            )
            self.end_date_entry.bind("<Return>", self.apply_end_and_users_to_all)
            self.user_total_entry.bind("<Return>", self.apply_end_and_users_to_all)
            quick = ttk.Frame(customer)
            quick.grid(row=1, column=4, columnspan=2, sticky="w", pady=4)
            ttk.Button(
                quick,
                text="同步日期/人数",
                width=12,
                command=self.apply_end_and_users_to_all,
            ).pack(side="left", padx=(0, 5))
            ttk.Button(
                quick,
                text="全部授权数9999",
                width=15,
                command=lambda: self.set_all_clients(9999),
            ).pack(side="left", padx=5)
            ttk.Button(
                quick,
                text="全部授权数0",
                width=13,
                command=lambda: self.set_all_clients(0),
            ).pack(side="left", padx=5)
            ttk.Button(
                quick,
                text="永久有效",
                width=10,
                command=self.set_permanent,
            ).pack(side="left", padx=5)

            advanced = ttk.Frame(customer)
            advanced.grid(row=2, column=0, columnspan=6, sticky="w", pady=(4, 0))
            ttk.Button(
                advanced,
                text="编辑公共 data 完整字段",
                command=self.edit_common_data,
            ).pack(side="left", padx=(0, 6))
            ttk.Button(
                advanced,
                text="编辑设备授权完整字段",
                command=self.edit_device,
            ).pack(side="left", padx=6)
            ttk.Label(
                advanced,
                text="key / sign / clientSign / date 由原 Java 逻辑自动生成，不手工编辑",
                style="Status.TLabel",
            ).pack(side="left", padx=10)

            product_box = ttk.LabelFrame(
                outer,
                text="公共产品授权全字段（横向滚动查看 / 双击完整编辑）",
                padding=(10, 8),
            )
            product_box.pack(fill="both", expand=True)
            table = ttk.Frame(product_box)
            table.pack(fill="both", expand=True)
            columns = (
                "code",
                "role",
                "client",
                "users",
                "start",
                "end",
                "version",
                "total",
                "amount_group",
                "record_group",
                "details",
            )
            self.tree = ttk.Treeview(
                table,
                columns=columns,
                show="headings",
                selectmode="extended",
            )
            headings = {
                "code": "产品编码 productCode",
                "role": "数量用途",
                "client": "授权数 clientNum",
                "users": "用户上限 userLimitNum",
                "start": "开始时间 startDate",
                "end": "结束时间 endDate",
                "version": "版本 productVersion",
                "total": "总量 totalAmount",
                "amount_group": "每组数量 amountPreGroup",
                "record_group": "每组记录 recordPreGroup",
                "details": "产品明细 productDetailLicenses",
            }
            widths = {
                "code": 280,
                "role": 130,
                "client": 160,
                "users": 190,
                "start": 210,
                "end": 210,
                "version": 170,
                "total": 150,
                "amount_group": 210,
                "record_group": 210,
                "details": 220,
            }
            for column in columns:
                self.tree.heading(column, text=headings[column])
                self.tree.column(
                    column,
                    width=widths[column],
                    minwidth=90,
                    anchor="w" if column in ("code", "details") else "center",
                )
            vertical = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
            horizontal = ttk.Scrollbar(table, orient="horizontal", command=self.tree.xview)
            self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
            self.tree.grid(row=0, column=0, sticky="nsew")
            vertical.grid(row=0, column=1, sticky="ns")
            horizontal.grid(row=1, column=0, sticky="ew")
            table.rowconfigure(0, weight=1)
            table.columnconfigure(0, weight=1)
            self.tree.bind("<Double-1>", self.on_double_click)

            actions = ttk.Frame(product_box)
            actions.pack(fill="x", pady=(8, 0))
            ttk.Button(actions, text="编辑选中完整字段", command=self.edit_product).pack(
                side="left", padx=(0, 4)
            )
            ttk.Button(
                actions,
                text="编辑选中授权数量",
                command=self.bulk_client_num,
            ).pack(side="left", padx=4)
            ttk.Button(
                actions,
                text="编辑选中用户上限",
                command=lambda: self.bulk_integer("userLimitNum", "用户上限"),
            ).pack(side="left", padx=4)
            ttk.Button(
                actions,
                text="编辑选中结束时间",
                command=self.bulk_end_date,
            ).pack(side="left", padx=4)
            ttk.Button(
                actions,
                text="查看完整配置 JSON",
                command=self.show_complete_config,
            ).pack(side="left", padx=4)
            ttk.Label(actions, textvariable=self.product_summary).pack(side="left", padx=10)
            self.generate_button = ttk.Button(
                actions,
                text="生成双证书部署包",
                style="Primary.TButton",
                command=self.generate_output,
            )
            self.generate_button.pack(side="right")

        def set_busy(self, value: bool, text: Optional[str] = None) -> None:
            self.busy = value
            state = "disabled" if value else "normal"
            for button in (
                self.load_button,
                self.load_key_button,
                self.new_key_button,
                self.generate_button,
            ):
                button.configure(state=state)
            self.root.configure(cursor="watch" if value else "")
            if text:
                self.status.set(text)

        def remember(self, kind: str, path: str) -> None:
            combo = self.path_entries[kind]
            values = list(combo.cget("values"))
            if path in values:
                values.remove(path)
            combo.configure(values=[path] + values[:9])

        def browse_path(self, kind: str) -> None:
            settings = {
                "guard_cer": (
                    "选择服务器原有且绝不替换的 pangus.cer",
                    (("CER", "*.cer"), ("所有文件", "*")),
                ),
                "cer": (
                    "选择当前能解开 IMS/PGPG License 的证书（首次与启动保护 CER 相同）",
                    (("CER", "*.cer"), ("所有文件", "*")),
                ),
                "ims": ("选择服务器现有的 ims.license", (("License", "*.license"), ("所有文件", "*"))),
                "pgpg": ("选择服务器现有的 pgpg.license", (("License", "*.license"), ("所有文件", "*"))),
                "properties": (
                    "选择服务器 configprod/ims.properties",
                    (("Properties", "*.properties"), ("所有文件", "*")),
                ),
                "key": (
                    "选择以前保存的 issuer_keys.json",
                    (("Issuer keys", "*.json"), ("所有文件", "*")),
                ),
            }
            title, filetypes = settings[kind]
            path = filedialog.askopenfilename(title=title, filetypes=filetypes)
            if not path:
                return
            variable = {
                "guard_cer": self.guard_cer_path,
                "cer": self.cer_path,
                "ims": self.ims_path,
                "pgpg": self.pgpg_path,
                "properties": self.properties_path,
                "key": self.key_path,
            }[kind]
            variable.set(path)
            self.remember(kind, path)
            if kind == "guard_cer" and not self.cer_path.get().strip():
                self.cer_path.set(path)
                self.remember("cer", path)

        def edit_common_data(self) -> None:
            if self.ims_document is None:
                messagebox.showinfo("提示", "请先加载服务器文件", parent=self.root)
                return
            current = dict(self.common_data)
            current.pop("clientName", None)
            current.update(
                {
                    "clientMac": self.client_mac.get().strip(),
                    "startDate": self.start_date.get().strip(),
                    "endDate": self.end_date.get().strip(),
                }
            )

            def save(value: Dict[str, Any]) -> None:
                updated = dict(value)
                updated.pop("clientName", None)
                self.common_data = updated
                self.client_mac.set(str(updated.get("clientMac", self.client_mac.get())))
                self.start_date.set(str(updated.get("startDate", self.start_date.get())))
                self.end_date.set(str(updated.get("endDate", self.end_date.get())))
                self.status.set("公共 data 完整字段已更新；IMS/PGPG clientName 仍由程序分别写入")

            JsonValueDialog(
                self.root,
                "编辑公共 data 完整字段",
                current,
                dict,
                save,
                "这里显示 data 的全部公共配置。clientName 不在此共用：生成时会分别按 IMS 和 PGPG 写入并重新签名。",
            )

        def edit_device(self) -> None:
            if self.ims_document is None:
                messagebox.showinfo("提示", "请先加载服务器文件", parent=self.root)
                return

            def save(value: Dict[str, Any]) -> None:
                self.device = normalize_editor_device(value)
                ids = self.device.get("deviceIds", [])
                count = len(ids) if isinstance(ids, list) else 0
                self.status.set(f"设备授权完整字段已更新 | deviceIds: {count} 个")

            JsonValueDialog(
                self.root,
                "编辑设备授权完整字段",
                dict(self.device),
                dict,
                save,
                "这里是 device 对象的全部字段，包括 controlMode、cameraControlMode、deviceIds 及 uncontrolledDeviceBrands（如原文件存在）。",
            )

        def auto_load_reference(self) -> None:
            reference = self.base_dir / "reference"
            cer = reference / "pangus.cer"
            ims = reference / "ims.license"
            pgpg = reference / "pgpg.license"
            properties = reference / "ims.properties"
            if cer.is_file() and ims.is_file() and pgpg.is_file():
                self.guard_cer_path.set(str(cer))
                self.cer_path.set(str(cer))
                self.ims_path.set(str(ims))
                self.pgpg_path.set(str(pgpg))
                if properties.is_file():
                    self.properties_path.set(str(properties))
                    self.load_trio(silent=True)

        def load_trio(self, silent: bool = False) -> None:
            if self.busy:
                return
            try:
                guard_cer = Path(self.guard_cer_path.get().strip()).expanduser()
                cer = Path(self.cer_path.get().strip()).expanduser()
                ims_path = Path(self.ims_path.get().strip()).expanduser()
                pgpg_path = Path(self.pgpg_path.get().strip()).expanduser()
                properties_path = Path(self.properties_path.get().strip()).expanduser()
                for label, path in (
                    ("启动保护 pangus.cer", guard_cer),
                    ("License 解密 CER", cer),
                    ("ims.license", ims_path),
                    ("pgpg.license", pgpg_path),
                    ("ims.properties", properties_path),
                ):
                    if not path.is_file():
                        raise ToolError(f"{label} 不存在: {path}")
                properties_values = read_ims_properties(properties_path)
                licensor_name = properties_values["licensor.name"]
                run_java_guard_verifier(guard_cer)
                last_error: Optional[Exception] = None
                for encoding in ("UTF-8", "GB18030"):
                    try:
                        ims_document = decode_license_document(cer, ims_path, encoding)
                        pgpg_document = decode_license_document(cer, pgpg_path, encoding)
                        common = common_config_from_documents(ims_document, pgpg_document)
                        ims_check = inspect_license(
                            cer, ims_path, licensor_name, encoding
                        )
                        pgpg_check = inspect_license(
                            cer, pgpg_path, licensor_name, encoding
                        )
                        if not all(
                            item["verification"]["licensorSign"] is True
                            for item in (ims_check, pgpg_check)
                        ):
                            raise ToolError("licensor.name 与服务器 licence 的 sign 不匹配")
                        break
                    except Exception as exc:
                        last_error = exc
                else:
                    raise ToolError(f"服务器三件套解密失败: {last_error}")

                self.ims_document = ims_document
                self.pgpg_document = pgpg_document
                self.common_data = dict(common["data"])
                self.products = [dict(item) for item in common["products"]]
                self.device = dict(common["device"])
                self.properties_values = properties_values
                self.licensor_name = licensor_name
                self.client_mac.set(str(self.common_data.get("clientMac", "")))
                self.start_date.set(str(self.common_data.get("startDate", "")))
                self.end_date.set(str(self.common_data.get("endDate", "")))
                self.user_total.set(str(common["userTotalNum"]))
                self.guard_cer_path.set(str(guard_cer.resolve()))
                self.cer_path.set(str(cer.resolve()))
                self.ims_path.set(str(ims_path.resolve()))
                self.pgpg_path.set(str(pgpg_path.resolve()))
                self.properties_path.set(str(properties_path.resolve()))
                for kind, path in (
                    ("guard_cer", guard_cer),
                    ("cer", cer),
                    ("ims", ims_path),
                    ("pgpg", pgpg_path),
                    ("properties", properties_path),
                ):
                    self.remember(kind, str(path.resolve()))
                self.refresh_products()
                self.clear_keys_if_mismatched()
                self.status.set(
                    f"三件套加载成功 | IMS/PGPG 配置一致 | {len(self.products)} 个产品 | "
                    f"{format_key_license_quantities(self.products)} | "
                    "clientSign、licensorSign、PGFA 启动保护全部通过 | "
                    f"licensor.name: {licensor_name} | 根指纹: {common['rootFingerprint']}"
                )
            except Exception as exc:
                if silent:
                    self.status.set("内置服务器三件套自动加载失败，请手工选择文件")
                else:
                    messagebox.showerror("加载失败", str(exc), parent=self.root)

        def clear_keys_if_mismatched(self) -> None:
            if self.root_key is None or self.client_key is None or self.ims_document is None:
                return
            if not public_keys_equal(
                public_key_part(self.root_key), self.ims_document["rootPublic"]
            ) or not public_keys_equal(
                public_key_part(self.client_key), self.ims_document["clientPublic"]
            ):
                self.root_key = None
                self.client_key = None
                self.key_source = ""
                self.key_path.set("")

        def load_signing_key(self) -> None:
            if self.busy:
                return
            try:
                if self.ims_document is None:
                    raise ToolError("请先加载服务器三件套")
                path = Path(self.key_path.get().strip()).expanduser()
                if not path.is_file():
                    raise ToolError("请选择 issuer_keys.json")
                root_key, client_key, stored_licensor = load_issuer_material(path)
                if client_key is None:
                    raise ToolError("该文件没有客户私钥，请选择完整的 issuer_keys.json")
                if stored_licensor and stored_licensor != self.licensor_name:
                    raise ToolError("密钥包中的 licensor.name 与服务器配置不一致")
                if not public_keys_equal(
                    public_key_part(root_key), self.ims_document["rootPublic"]
                ) or not public_keys_equal(
                    public_key_part(client_key), self.ims_document["clientPublic"]
                ):
                    raise ToolError(
                        "该密钥包不属于当前服务器三件套。为避免混用，已拒绝加载；需要换证请点“生成新密钥对”"
                    )
                self.root_key = root_key
                self.client_key = client_key
                self.key_source = str(path.resolve())
                self.key_path.set(str(path.resolve()))
                self.remember("key", str(path.resolve()))
                self.status.set(
                    f"签发私钥与当前三件套完全匹配 | 根指纹: "
                    f"{public_key_fingerprint(public_key_part(root_key))}"
                )
            except Exception as exc:
                messagebox.showerror("加载签发私钥失败", str(exc), parent=self.root)

        def generate_new_keys(self) -> None:
            if self.busy:
                return
            if self.ims_document is None or self.pgpg_document is None:
                messagebox.showerror("无法生成", "请先加载服务器三件套", parent=self.root)
                return
            if not messagebox.askyesno(
                "确认生成新密钥",
                "将按服务器源逻辑生成一组新根密钥和一组新客户密钥。\n"
                f"新根证书将保存为 {LICENSE_CERT_NAME}；原 pangus.cer 保持不变。\n"
                "同时生成新的 ims.license、pgpg.license 和修改后的 ims.properties。\n\n"
                f"licensor.name: {self.licensor_name}\n\n是否继续？",
                parent=self.root,
            ):
                return
            self.set_busy(True, "正在生成两组 1024 位 RSA 密钥，请稍候...")

            def worker() -> None:
                try:
                    self.job_queue.put(("keys_ok", generate_rsa_key(), generate_rsa_key()))
                except Exception as exc:
                    self.job_queue.put(("error", exc))

            threading.Thread(target=worker, daemon=True).start()
            self.root.after(100, self.poll_job)

        def refresh_products(self, selected: Optional[Sequence[int]] = None) -> None:
            self.tree.delete(*self.tree.get_children())
            for index, product in enumerate(self.products):
                details = product.get("productDetailLicenses", [])
                if isinstance(details, list):
                    details_summary = f"{len(details)} 项" if details else "[]"
                else:
                    details_summary = "格式错误"
                self.tree.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(
                        product.get("productCode", ""),
                        client_num_role(product.get("productCode", "")),
                        product.get("clientNum", 0),
                        product.get("userLimitNum", self.user_total.get()),
                        product.get("startDate", self.start_date.get()),
                        product.get("endDate", self.end_date.get()),
                        product.get("productVersion", ""),
                        product.get("totalAmount", -1),
                        product.get("amountPreGroup", 0),
                        product.get("recordPreGroup", 1000),
                        details_summary,
                    ),
                )
            self.product_summary.set(
                f"{len(self.products)} 个产品 | {format_key_license_quantities(self.products)}"
            )
            if selected:
                valid = [str(index) for index in selected if str(index) in self.tree.get_children()]
                if valid:
                    self.tree.selection_set(valid)
                    self.tree.see(valid[0])

        def selected_indices(self, one: bool = False) -> List[int]:
            indices = sorted(int(item) for item in self.tree.selection())
            if not indices:
                raise ToolError("请先选择产品")
            if one and len(indices) != 1:
                raise ToolError("完整编辑时只能选择一个产品")
            return indices

        def on_double_click(self, event: Any) -> None:
            row = self.tree.identify_row(event.y)
            if row:
                self.tree.selection_set(row)
                self.edit_product()

        def edit_product(self) -> None:
            try:
                index = self.selected_indices(one=True)[0]
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return

            def save(product: Dict[str, Any]) -> None:
                self.products[index] = product
                self.refresh_products([index])

            ProductDialog(self.root, self.products[index], save)

        def bulk_client_num(self) -> None:
            try:
                indices = self.selected_indices()
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return
            roles = {
                client_num_role(self.products[index].get("productCode", ""))
                for index in indices
            }
            role_label = next(iter(roles)) if len(roles) == 1 else "授权数量"
            value = simpledialog.askinteger(
                "批量编辑 clientNum",
                f"把选中的 {len(indices)} 个产品的{role_label}（clientNum）修改为：",
                initialvalue=get_int(
                    self.products[indices[0]].get("clientNum", 0),
                    "clientNum",
                    0,
                ),
                minvalue=0,
                parent=self.root,
            )
            if value is None:
                return
            for index in indices:
                self.products[index]["clientNum"] = value
            self.refresh_products(indices)
            self.status.set(
                f"已修改 {len(indices)} 个产品的 clientNum | "
                f"{format_key_license_quantities(self.products)}"
            )

        def bulk_integer(self, field: str, label: str) -> None:
            try:
                indices = self.selected_indices()
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return
            value = simpledialog.askinteger(
                "批量编辑",
                f"把选中的 {len(indices)} 个产品的{label}修改为：",
                initialvalue=get_int(self.products[indices[0]].get(field, 0), label, 0),
                minvalue=0,
                parent=self.root,
            )
            if value is None:
                return
            for index in indices:
                self.products[index][field] = value
            self.refresh_products(indices)

        def bulk_end_date(self) -> None:
            try:
                indices = self.selected_indices()
            except ToolError as exc:
                messagebox.showinfo("提示", str(exc), parent=self.root)
                return
            value = simpledialog.askstring(
                "批量编辑",
                f"把选中的 {len(indices)} 个产品结束时间修改为：",
                initialvalue=str(self.products[indices[0]].get("endDate", "")),
                parent=self.root,
            )
            if value is None:
                return
            try:
                end_value = value.strip()
                parse_datetime(end_value, "结束时间")
                for index in indices:
                    start = str(self.products[index].get("startDate", ""))
                    if parse_datetime(start, "开始时间") >= parse_datetime(
                        end_value, "结束时间"
                    ):
                        raise ToolError(
                            f"{self.products[index].get('productCode')} 的结束时间不晚于开始时间"
                        )
                for index in indices:
                    self.products[index]["endDate"] = end_value
                self.refresh_products(indices)
            except ToolError as exc:
                messagebox.showerror("时间错误", str(exc), parent=self.root)

        def set_all_clients(self, value: int) -> None:
            if not self.products:
                messagebox.showinfo("提示", "请先加载服务器三件套", parent=self.root)
                return
            if not messagebox.askyesno(
                "确认修改全部 clientNum",
                f"这会把全部 {len(self.products)} 个产品的 clientNum 设为 {value}。\n"
                "包括 MES 产线数、SMT 产线数、WMS 仓库数、SSOP 客户端数和 IOT 数量。\n\n"
                "确认继续？",
                parent=self.root,
            ):
                return
            for product in self.products:
                product["clientNum"] = value
            self.refresh_products()
            self.status.set(
                f"全部 {len(self.products)} 个产品的 clientNum 已设为 {value} | "
                f"{format_key_license_quantities(self.products)}"
            )

        def set_permanent(self) -> None:
            if not self.products:
                messagebox.showinfo("提示", "请先加载服务器三件套", parent=self.root)
                return
            self.end_date.set(PERMANENT_END)
            for product in self.products:
                product["endDate"] = PERMANENT_END
            self.refresh_products()
            self.status.set(f"公共配置和全部产品结束时间已设为 {PERMANENT_END}")

        def apply_end_and_users_to_all(self, _event: Any = None) -> str:
            if not self.products:
                messagebox.showinfo("提示", "请先加载服务器三件套", parent=self.root)
                return "break"
            try:
                products, end_date, user_total = synchronize_product_end_and_users(
                    self.products,
                    self.start_date.get(),
                    self.end_date.get(),
                    self.user_total.get(),
                )
                self.products = products
                self.end_date.set(end_date)
                self.user_total.set(str(user_total))
                self.refresh_products()
                self.status.set(
                    f"已同步全部 {len(self.products)} 个产品："
                    f"结束时间 {end_date}，用户上限 {user_total}"
                )
            except ToolError as exc:
                messagebox.showerror("同步失败", str(exc), parent=self.root)
            return "break"

        def collect_values(
            self,
        ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any], int]:
            if self.ims_document is None or self.pgpg_document is None:
                raise ToolError("请先加载服务器三件套")
            data = dict(self.common_data)
            data.pop("clientName", None)
            data["clientMac"] = ":".join(normalize_macs(self.client_mac.get()))
            data["startDate"] = self.start_date.get().strip()
            data["endDate"] = self.end_date.get().strip()
            if parse_datetime(data["startDate"], "开始时间") >= parse_datetime(
                data["endDate"], "结束时间"
            ):
                raise ToolError("公共开始时间必须早于结束时间")
            user_total = get_int(self.user_total.get(), "用户总数", 1)
            products = normalize_editor_products(
                self.products,
                data["startDate"],
                data["endDate"],
                user_total,
            )
            return data, products, normalize_editor_device(self.device), user_total

        def show_complete_config(self) -> None:
            try:
                data, products, device, user_total = self.collect_values()
            except Exception as exc:
                messagebox.showerror("配置错误", str(exc), parent=self.root)
                return
            value = {
                "说明": "以下内容只读；生成时 IMS/PGPG 仅分别写入 clientName 和 clientSign",
                "licensorName": self.licensor_name,
                "双证书部署": {
                    "原启动保护证书": f"保留 {GUARD_CERT_NAME}，禁止替换",
                    "新License证书": LICENSE_CERT_NAME,
                    "ims.properties": f"licensor.file.name={LICENSE_CERT_NAME}",
                    "saas.properties": "不修改",
                },
                "partners": ["IMS", "PGPG"],
                "userTotalNum": user_total,
                "dataCommon": data,
                "关键授权数量": key_license_quantities(products),
                "products": products,
                "device": device,
                "source": {
                    "rootFingerprint": self.ims_document["rootFingerprint"],
                    "clientFingerprint": self.ims_document["clientFingerprint"],
                    "generatedAt": self.ims_document["outer"].get("date"),
                },
            }
            window = tk.Toplevel(self.root)
            window.title("完整配置（只读）")
            window.geometry("900x650")
            window.transient(self.root)
            frame = ttk.Frame(window, padding=10)
            frame.pack(fill="both", expand=True)
            text_widget = tk.Text(frame, wrap="none")
            vertical = ttk.Scrollbar(frame, orient="vertical", command=text_widget.yview)
            horizontal = ttk.Scrollbar(frame, orient="horizontal", command=text_widget.xview)
            text_widget.configure(
                yscrollcommand=vertical.set,
                xscrollcommand=horizontal.set,
            )
            text_widget.grid(row=0, column=0, sticky="nsew")
            vertical.grid(row=0, column=1, sticky="ns")
            horizontal.grid(row=1, column=0, sticky="ew")
            frame.rowconfigure(0, weight=1)
            frame.columnconfigure(0, weight=1)
            text_widget.insert("1.0", json_text(value, pretty=True))
            text_widget.configure(state="disabled")
            ttk.Button(window, text="关闭", command=window.destroy).pack(pady=(0, 10))

        def generate_output(self) -> None:
            if self.busy:
                return
            try:
                if self.root_key is None or self.client_key is None:
                    raise ToolError("请先点击“生成新密钥对”，或加载与当前三件套匹配的签发私钥")
                if not self.properties_values:
                    raise ToolError("请先加载服务器 configprod/ims.properties")
                data, products, device, user_total = self.collect_values()
                guard_cer_path = Path(self.guard_cer_path.get().strip()).expanduser()
                properties_path = Path(self.properties_path.get().strip()).expanduser()
                selected = filedialog.askdirectory(title="选择生成文件保存位置")
                if not selected:
                    return
                stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
                output_dir = Path(selected) / f"IMS_PGPG_License_{stamp}"
                root_changed = not public_keys_equal(
                    public_key_part(self.root_key), self.ims_document["rootPublic"]
                )
                mode = "新密钥换证" if root_changed else "原密钥续签"
                if not messagebox.askyesno(
                    "确认生成",
                    f"模式：{mode}\n"
                    f"licensor.name：{self.licensor_name}\n"
                    f"公共产品：{len(products)}\n用户总数：{user_total}\n"
                    f"关键授权数：{format_key_license_quantities(products)}\n"
                    f"输出目录：{output_dir}\n\n"
                    f"将生成 {LICENSE_CERT_NAME}、ims.license、pgpg.license，"
                    "并输出只修改一行的 config/ims.properties。\n"
                    f"服务器原 {GUARD_CERT_NAME} 必须保留，绝对不能替换。\n\n继续？",
                    parent=self.root,
                ):
                    return
            except Exception as exc:
                messagebox.showerror("无法生成", str(exc), parent=self.root)
                return
            self.set_busy(
                True,
                "正在验证原 pangus.cer 启动保护、生成三个授权文件并执行双验签...",
            )

            def worker() -> None:
                try:
                    manifest = build_dual_output(
                        output_dir,
                        self.ims_document,
                        self.pgpg_document,
                        data,
                        products,
                        device,
                        user_total,
                        self.root_key,
                        self.client_key,
                        guard_cer_path,
                        properties_path,
                        self.licensor_name,
                    )
                    self.job_queue.put(("build_ok", output_dir.resolve(), manifest))
                except Exception as exc:
                    self.job_queue.put(("error", exc))

            threading.Thread(target=worker, daemon=True).start()
            self.root.after(100, self.poll_job)

        def poll_job(self) -> None:
            try:
                result = self.job_queue.get_nowait()
            except queue.Empty:
                self.root.after(100, self.poll_job)
                return
            self.set_busy(False)
            if result[0] == "error":
                self.status.set("操作失败，未生成可部署文件")
                messagebox.showerror("操作失败", str(result[1]), parent=self.root)
                return
            if result[0] == "keys_ok":
                self.root_key = result[1]
                self.client_key = result[2]
                self.key_source = "new"
                self.key_path.set("本次新生成的 issuer_keys.json（生成文件时保存）")
                self.status.set(
                    "新根密钥和客户密钥已生成 | licensor.name: "
                    f"{self.licensor_name} | 根指纹: "
                    f"{public_key_fingerprint(public_key_part(self.root_key))}"
                )
                return
            output_dir: Path = result[1]
            manifest: Dict[str, Any] = result[2]
            file_lines = "\n".join(
                f"- {item['name']} ({item['size']} 字节)"
                for item in manifest["deployFiles"]
            )
            self.status.set(
                "生成完成 | PGFA 启动保护、IMS/PGPG 双解密和双验签全部通过 | "
                f"{manifest['productCount']} 个产品 | "
                f"{format_key_license_quantities(self.products)}"
            )
            messagebox.showinfo(
                "生成完成",
                "双证书部署包已生成，PGFA 启动保护及 IMS/PGPG 解密验签全部通过。\n\n"
                f"输出目录：{output_dir}\n\n部署文件：\n{file_lines}\n\n"
                f"关键授权数：{format_key_license_quantities(self.products)}\n\n"
                f"另需使用 config/ims.properties。\n\n原 {GUARD_CERT_NAME} 必须保留，"
                f"只新增 {LICENSE_CERT_NAME}；saas.properties 不修改。\n"
                "private 目录只离线保存。",
                parent=self.root,
            )

    root = tk.Tk()
    DualLicenseEditor(root)
    root.mainloop()


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        effective_argv = list(sys.argv[1:] if argv is None else argv)
        if not effective_argv:
            launch_gui()
            return 0
        if effective_argv == ["selftest"]:
            command_selftest(argparse.Namespace())
            return 0
        raise ToolError(
            "最终交付版只开放图形界面；请直接运行程序，不要使用旧的 build/readMe 命令"
        )
    except ToolError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("已取消", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
