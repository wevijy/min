#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""GROUP-destination crypto golden-vector generator — авторитетный
ground-truth из РЕАЛЬНОГО установленного python-rns (1.2.5+). Шаг 7
(Каналы/Группы) тонкий клин S-CH1 — wire-crit cross-test fixture.

КОРРЕКЦИЯ feasibility-дока (primary-source, не вторичная заметка):
  * `RNS/Destination.py:601-609,645-653` — для type==GROUP encrypt/
    decrypt = ЧИСТЫЙ `self.prv.encrypt/decrypt`, где `self.prv =
    Token(prv_bytes)`. НЕТ ratchet/context/HKDF (ratchet — только
    SINGLE-путь :595-599). PSK подаётся в Token СЫРЫМ ключом.
  * `RNS/Cryptography/Token.py:52-72` — `generate_key(AES_256_CBC) =
    os.urandom(64)`; `Token(key)`: len 32 → AES-128
    (sig=key[:16], enc=key[16:]), len 64 → AES-256
    (sig=key[:32], enc=key[32:]).
  * `RNS/Cryptography/Token.py:87-97` — `encrypt`:
        iv = os.urandom(16)
        ct = mode.encrypt(PKCS7.pad(data), enc_key, iv)
        signed = iv + ct
        return signed + HMAC.new(sig_key, signed).digest()
    Это значит: feasibility-claim `HKDF(psk,salt=dest_hash)` НЕВЕРЕН;
    `identity_hash=SHA-256(psk)[:16]` тоже НЕВЕРЕН (адрес GROUP ==
    SINGLE, PSK ортогонален адресу — см. Destination.hash:116-130).

`deterministic` строится транскрипцией Token.encrypt с фикс. IV,
ИСПОЛЬЗУЯ RNS-примитивы (AES/PKCS7/HMAC) — байт-идентично тому, что
эмитит реальный Token для этого IV; каждый вектор само-проверяется
реальным `Token(psk).decrypt`. `group_dest_decrypt` — токены из
РЕАЛЬНОГО `Destination(IN,GROUP).encrypt` (random IV): доказывает,
что GROUP-wire == Token(psk)-wire через настоящий Destination-API.

Скрипт — репродуцируемый авторитет; JSON — фиксированный golden,
против которого Rust `min-crypto::Token` cross-тестится byte-exact
(проектный wire red-line; урок SEC-2: self-consistent Rust-тестов мало).

Запуск: ~/.local/share/uv/tools/rns/bin/python \
            tests/interop/gen_group_vectors.py > tests/interop/group_vectors.json
"""
import json
import sys

import RNS
from RNS.Cryptography import HMAC, PKCS7
from RNS.Cryptography.AES import AES_128_CBC, AES_256_CBC
from RNS.Cryptography.Token import Token
from RNS.Destination import Destination

# Изолируем GROUP-крипто от НЕсвязанного transport-registry side-effect
# (`Destination.__init__:196` требует запущенный Reticulum). Патчим ТОЛЬКО
# регистрацию — `Destination.encrypt/decrypt` для GROUP (Destination.py:
# 601-653) остаётся РЕАЛЬНЫМ/непатченным = авторитет сохранён.
RNS.Transport.register_destination = staticmethod(lambda *a, **k: None)


def _token_encrypt_fixed_iv(psk: bytes, iv: bytes, data: bytes) -> bytes:
    """Транскрипт `Token.encrypt` (Token.py:87-97) с фикс. IV на
    RNS-примитивах. len(psk)==64 → AES-256, ==32 → AES-128 (Token.py:62-72)."""
    if len(psk) == 64:
        sig_key, enc_key, mode = psk[:32], psk[32:], AES_256_CBC
    elif len(psk) == 32:
        sig_key, enc_key, mode = psk[:16], psk[16:], AES_128_CBC
    else:
        raise ValueError(f"PSK must be 32 or 64 bytes, got {len(psk)}")
    ct = mode.encrypt(plaintext=PKCS7.pad(data), key=enc_key, iv=iv)
    signed = iv + ct
    return signed + HMAC.new(sig_key, signed).digest()


def det_vec(psk: bytes, iv: bytes, data: bytes) -> dict:
    token = _token_encrypt_fixed_iv(psk, iv, data)
    # Само-проверка реальным Token: наш транскрипт == то, что Token
    # принимает за валидный токен для этого psk (двусторонний якорь).
    assert Token(psk).decrypt(token) == data, "deterministic self-check failed"
    return {
        "psk_hex": psk.hex(),
        "iv_hex": iv.hex(),
        "plaintext_hex": data.hex(),
        "token_hex": token.hex(),
        "aes": 256 if len(psk) == 64 else 128,
    }


def decrypt_vec(psk: bytes, data: bytes) -> dict:
    """Реальный `Token(psk).encrypt` (random IV) — Rust decrypt обязан
    восстановить ровно plaintext (авторитет: читаем python-wire)."""
    token = Token(psk).encrypt(data)
    assert Token(psk).decrypt(token) == data
    return {
        "psk_hex": psk.hex(),
        "plaintext_hex": data.hex(),
        "token_hex": token.hex(),
        "aes": 256 if len(psk) == 64 else 128,
    }


def group_dest_decrypt_vec(psk: bytes, data: bytes) -> dict:
    """Токен из РЕАЛЬНОГО `Destination(IN,GROUP).encrypt`. Доказывает
    end-to-end через настоящий Destination-API, что GROUP-wire ==
    Token(psk)-wire (Rust min-crypto::Token decrypt обязан recover)."""
    dest = Destination(RNS.Identity(), Destination.IN, Destination.GROUP, "min", "channel")
    dest.load_private_key(psk)
    token = dest.encrypt(data)
    # Якорь коррекции: GROUP-destination токен дешифруется ЧИСТЫМ Token(psk).
    assert Token(psk).decrypt(token) == data, "GROUP-dest token != Token(psk) wire"
    assert dest.decrypt(token) == data
    return {
        "psk_hex": psk.hex(),
        "plaintext_hex": data.hex(),
        "token_hex": token.hex(),
        "aes": 256 if len(psk) == 64 else 128,
    }


# Фиксированные (не-random) ключи/IV — JSON стабилен и ревьюабелен.
PSK256 = bytes(range(64))
PSK256_B = bytes((i * 7 + 3) & 0xFF for i in range(64))
PSK128 = bytes(range(32))
IV0 = bytes(16)
IVR = bytes(range(16))
IVA = bytes([0xA5] * 16)

# Граничные plaintext: пусто; 1B; 15B (PKCS7 +1); 16B (PKCS7 +полный блок);
# 31B; 32B (мульти-блок ровно); 64B-диапазон.
PT = {
    "empty": b"",
    "one": b"\x00",
    "b15": bytes(range(15)),
    "b16": bytes(range(16)),
    "b31": bytes(range(31)),
    "b32": bytes(range(32)),
    "range64": bytes(range(64)),
    "text": "канал: привет мир".encode("utf-8"),
}

if __name__ == "__main__":
    out = {
        "_source": "python-rns " + RNS.__version__ + " real installed source",
        "_note": "GROUP encrypt/decrypt = pure Token(psk) "
                 "(Destination.py:601-653, NO HKDF/ratchet/context). "
                 "Token: len64=AES-256 sig[:32]/enc[32:], len32=AES-128 "
                 "sig[:16]/enc[16:] (Token.py:52-72). encrypt = "
                 "iv(16)+AES_CBC(PKCS7(pt),enc,iv)+HMAC-SHA256(sig,iv+ct) "
                 "(Token.py:87-97). Rust min-crypto::Token::from_derived_key "
                 "must match byte-exact (project wire red-line). Corrects "
                 "feasibility-doc claims HKDF(psk,salt) & identity_hash="
                 "SHA256(psk)[:16] — BOTH WRONG.",
        "aes256_key_len": 64,
        "aes128_key_len": 32,
        "deterministic": [
            det_vec(PSK256, IV0, PT["empty"]),
            det_vec(PSK256, IVR, PT["one"]),
            det_vec(PSK256, IVA, PT["b15"]),
            det_vec(PSK256, IVR, PT["b16"]),
            det_vec(PSK256, IV0, PT["b31"]),
            det_vec(PSK256, IVA, PT["b32"]),
            det_vec(PSK256_B, IVR, PT["range64"]),
            det_vec(PSK256, IVR, PT["text"]),
            det_vec(PSK128, IVR, PT["b16"]),   # AES-128 ветка mode-split
            det_vec(PSK128, IVA, PT["text"]),
        ],
        "decrypt": [
            decrypt_vec(PSK256, PT["empty"]),
            decrypt_vec(PSK256, PT["b16"]),
            decrypt_vec(PSK256, PT["range64"]),
            decrypt_vec(PSK256, PT["text"]),
            decrypt_vec(PSK128, PT["b32"]),
        ],
        "group_dest_decrypt": [
            group_dest_decrypt_vec(PSK256, PT["empty"]),
            group_dest_decrypt_vec(PSK256, PT["text"]),
            group_dest_decrypt_vec(PSK256, PT["range64"]),
            group_dest_decrypt_vec(PSK128, PT["b16"]),
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
