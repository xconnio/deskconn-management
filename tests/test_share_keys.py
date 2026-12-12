"""Test vectors for SPEC.md's key derivation, computed with xconn-crypto's derive_key
(HKDF-SHA256, no salt). The daemon (Go) and the browser (WASM) must produce the same bytes."""

import base64

from xconn import crypto

from deskconn.share import helpers

SECRET = bytes(range(32))
SHARED = bytes([0x11]) * 32  # stands in for an X25519 shared secret


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


SHARE_ID = bytes(range(0xA0, 0xB0))


def test_public_link_token():
    # https://share.deskconn.com/#<token>: the share id and the secret, as one opaque token.
    token = b64url(SHARE_ID + SECRET)
    assert token == "oKGio6SlpqeoqaqrrK2urwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
    raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    assert b64url(raw[:16]) == "oKGio6SlpqeoqaqrrK2urw"  # the share id, as the service knows it
    assert raw[16:] == SECRET


def test_link_key_vectors():

    ticket = b64url(bytes(crypto.derive_key(SECRET, b"deskconn-share-auth")))
    assert ticket == "cpgYcwIQ-_HowGvRJhaOkuWyG8YL1JL07WCGAdYgqC0"
    assert helpers.hash_ticket(ticket) == "f015fdcfef4983f51ab7b23e460a78e5966854cb60a73ac5929794fe75f766e9"

    content_key = bytes(crypto.derive_key(SECRET, b"deskconn-share-content"))
    assert content_key.hex() == "eb884a7bcf4110ef71d3d22189938cc71cdc037184af105b2cb1fdf4c100e9c1"


def test_stream_key_vectors():
    content_key = bytes(crypto.derive_key(SECRET, b"deskconn-share-content"))
    ikm = SHARED + content_key
    f2b = "29f49eef44055eedcad5a23a2407d57a157bf81443e8f4f39a46b775d8266eab"
    b2f = "15af2630fb12c0bb4319723a1bb2bcd93d9449e8fc8c0d00ff1b938613d34c50"
    assert bytes(crypto.derive_key(ikm, b"frontendToBackend")).hex() == f2b
    assert bytes(crypto.derive_key(ikm, b"backendToFrontend")).hex() == b2f
