#!/usr/bin/env python3
"""Decrypt WorkBuddy credential fields from the examined desktop build.

Dependencies: cryptography; openai is needed only with --verify-llm.
The script never prints decrypted credentials. --output writes a new plaintext JSON file.
The built-in key applies to WorkBuddy 37.10.3-43 only.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MARKER = b"loggerGet\0loggerIn\0loggerOut\0"
OBFUSCATED_SIZE = 0x308
JSON_SIZE = 0x305
MASK = 0xFFFFFFFF
CURRENT_VERSION = "37.10.3-43"
# Derived AES-256 field key from the current WorkBuddy.exe build (37.10.3-43).
# Pass --exe to derive the key from a compatible WorkBuddy.exe build instead.
CURRENT_VERSION_KEY_HEX = "c74aaf9df09104a5e0b1fd02d1c2b1ea586e4066844933f3279721c688d44055"


def derive_key(executable: Path) -> tuple[bytes, str]:
    binary = executable.read_bytes()
    marker_at = binary.find(MARKER)
    if marker_at < 0 or binary.find(MARKER, marker_at + 1) >= 0:
        raise ValueError("无法定位唯一的 loggerGet 原生数据；此版本不受支持")
    start = marker_at + len(MARKER)
    data = bytearray(binary[start : start + OBFUSCATED_SIZE])
    if len(data) != OBFUSCATED_SIZE:
        raise ValueError("loggerGet 原生数据不完整")

    # WorkBuddy.exe RVA 0x308170: 18 rounds over each 8-byte block.
    for offset in range(0, len(data), 8):
        left, right = struct.unpack_from("<II", data, offset)
        total = 0x1FE68F02
        for _ in range(18):
            right_mix = (
                (((left << 4) + 0xB703F9AC) & MASK)
                ^ ((left + total) & MASK)
                ^ (((left >> 5) + 0x696B3986) & MASK)
            )
            right = (right - right_mix) & MASK
            left_mix = (
                (((right << 4) + 0x1E894EF2) & MASK)
                ^ ((right + total) & MASK)
                ^ (((right >> 5) + 0x4A12DBE9) & MASK)
            )
            left = (left - left_mix) & MASK
            total = (total + 0x61C88647) & MASK
        struct.pack_into("<II", data, offset, left, right)

    try:
        payload = json.loads(data[:JSON_SIZE].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("loggerGet 数据解码失败；此版本不受支持") from exc
    finally:
        data[:] = b"\0" * len(data)

    encoded = payload.get("atRestSecretKey")
    if payload.get("version") != 1 or not isinstance(encoded, str) or len(encoded) != 44:
        raise ValueError("atRestSecretKey 格式无效")
    raw = canonical_base64(encoded, "atRestSecretKey", 32)
    if not any(raw):
        raise ValueError("atRestSecretKey 是无效的全零值")
    key = hashlib.sha256(encoded.encode("utf-8")).digest()
    key_id = hashlib.sha256(key).hexdigest()[:16]
    return key, key_id


def canonical_base64(value: str, label: str, expected_size: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label} 不是 Base64 字符串")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError(f"{label} 的 Base64 格式无效") from exc
    if base64.b64encode(data).decode("ascii") != value:
        raise ValueError(f"{label} 不是规范 Base64")
    if expected_size is not None and len(data) != expected_size:
        raise ValueError(f"{label} 的长度无效")
    return data


def length_prefixed(value: str) -> bytes:
    data = value.encode("utf-8")
    return struct.pack(">I", len(data)) + data


def field_aad(key_id: str) -> bytes:
    return b"".join(
        (
            b"WB-AAD\0",
            b"\x01",
            length_prefixed("WBEV1"),
            length_prefixed("sym-v1"),
            struct.pack(">I", 1),
            length_prefixed(key_id),
            b"\x02\x00\x00",
        )
    )


def decrypt_wrapper(wrapper: dict, key: bytes, key_id: str) -> str:
    if wrapper.get("$wbEncrypted") != 1 or not isinstance(wrapper.get("envelope"), str):
        raise ValueError("字段不是受支持的加密封装")
    if "scheme" in wrapper:
        raise ValueError(f"不支持的加密方案：{wrapper['scheme']}")
    try:
        envelope = json.loads(canonical_base64(wrapper["envelope"], "envelope"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("envelope 不是有效 JSON") from exc
    if envelope.get("suite") != 1 or envelope.get("keyId") != key_id:
        raise ValueError("密文 suite 不受支持或 keyId 不匹配")
    nonce = canonical_base64(envelope.get("nonce"), "nonce", 12)
    tag = canonical_base64(envelope.get("authTag"), "authTag", 16)
    ciphertext = canonical_base64(envelope.get("ciphertext"), "ciphertext")
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext + tag, field_aad(key_id))
        return plaintext.decode("utf-8")
    except Exception as exc:
        raise ValueError("AES-GCM 认证失败或明文编码无效") from exc


def decrypt_tree(value, key: bytes, key_id: str, path: str = "") -> tuple[object, list[str]]:
    if isinstance(value, dict):
        if value.get("$wbEncrypted") == 1:
            return decrypt_wrapper(value, key, key_id), [path]
        result = {}
        fields = []
        for name, item in value.items():
            child, found = decrypt_tree(item, key, key_id, f"{path}.{name}" if path else name)
            result[name] = child
            fields.extend(found)
        return result, fields
    if isinstance(value, list):
        result = []
        fields = []
        for index, item in enumerate(value):
            child, found = decrypt_tree(item, key, key_id, f"{path}[{index}]")
            result.append(child)
            fields.extend(found)
        return result, fields
    return value, []


def verify_llm(session: dict, model: str) -> None:
    from openai import APIStatusError, OpenAI

    token = session.get("auth", {}).get("accessToken")
    if not isinstance(token, str) or not token:
        raise ValueError("没有可用的 auth.accessToken")
    headers = {"X-Product": "WorkBuddy", "X-Model-ID": model}
    user_id = session.get("account", {}).get("uid")
    if user_id:
        headers["X-User-Id"] = str(user_id)
    # max_retries=0 ensures this code submits only one LLM request.
    client = OpenAI(
        api_key=token,
        base_url="https://www.workbuddy.cn/v2",
        default_headers=headers,
        max_retries=0,
        timeout=30.0,
    )
    try:
        stream = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "请只回复 OK。"}],
            max_tokens=256,
            stream=True,
        )
        chunks = []
        event_count = 0
        event_code = None
        finish_reason = None
        for chunk in stream:
            event_count += 1
            extra = getattr(chunk, "model_extra", None) or {}
            event_code = event_code or extra.get("code") or getattr(chunk, "code", None)
            for choice in chunk.choices or []:
                if choice.delta and choice.delta.content:
                    chunks.append(choice.delta.content)
                finish_reason = choice.finish_reason or finish_reason
    except APIStatusError as exc:
        code = None
        try:
            body = exc.response.json()
            code = body.get("code") or body.get("error", {}).get("code")
        except (ValueError, AttributeError, TypeError):
            pass
        raise RuntimeError(f"LLM 请求失败：HTTP {exc.status_code}，错误码 {code or '未知'}") from None
    finally:
        client.close()
    reply = "".join(chunks)
    if not reply:
        raise RuntimeError(
            f"LLM 流式请求结束，但未收到文本回复；事件数={event_count}，"
            f"事件码={event_code or '无'}，结束原因={finish_reason or '无'}"
        )
    print(f"LLM 流式验证成功：模型 {model}，回复：{reply[:300]}")


def main() -> int:
    parser = argparse.ArgumentParser(description="解密 WorkBuddy 共享凭证文件中的所有受保护字段")
    parser.add_argument(
        "--exe", default="",
        help=f"可选：兼容版本的 WorkBuddy.exe；留空时使用内置的 {CURRENT_VERSION} 密钥",
    )
    parser.add_argument(
        "--auth-file", type=Path, required=True,
        help="你指定的 workbuddy-desktop.info 加密凭证文件",
    )
    parser.add_argument("--output", type=Path, help="可选：将完整明文 JSON 写入新文件，不覆盖已有文件")
    parser.add_argument("--verify-llm", action="store_true", help="用解密后的 token 发起一次流式 LLM 请求")
    parser.add_argument("--model", default="hy4free", help="验证使用的模型，默认 hy4free")
    args = parser.parse_args()

    if args.exe:
        key, key_id = derive_key(Path(args.exe))
    else:
        key = bytes.fromhex(CURRENT_VERSION_KEY_HEX)
        key_id = hashlib.sha256(key).hexdigest()[:16]
    source = json.loads(args.auth_file.read_text(encoding="utf-8"))
    session, fields = decrypt_tree(source, key, key_id)
    print(f"解密并认证成功：{len(fields)} 个字段；keyId={key_id}；未显示明文")
    for field in fields:
        print(f"  {field}")
    if args.output:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(args.output, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(session, output, ensure_ascii=False, indent=2)
            output.write("\n")
        print(f"明文 JSON 已写入：{args.output.resolve()}")
    if args.verify_llm:
        verify_llm(session, args.model)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f"错误：{error}", file=sys.stderr)
        sys.exit(1)
