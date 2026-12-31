import copy
import os
import pickle
from concurrent.futures import ThreadPoolExecutor

import pytest

from ratchet import HEADER_LEN, MAX_SKIP, Header, KeyPair, RatchetError, Session


def pair():
    sk, bob = os.urandom(32), KeyPair.generate()
    return Session.initiator(sk, *bob.public), Session.responder(sk, bob)


def send(a, b, msg):
    assert b.decrypt(*a.encrypt(msg)) == msg


def test_conversation():
    a, b = pair()
    for i in range(10):
        send(a, b, f"a{i}".encode())
        send(a, b, b"again")
        send(b, a, f"b{i}".encode())


def test_out_of_order_across_ratchet():
    a, b = pair()
    m0, m1, m2 = (a.encrypt(x) for x in (b"0", b"1", b"2"))
    assert b.decrypt(*m2) == b"2"
    send(b, a, b"reply")
    send(a, b, b"new chain")
    assert b.decrypt(*m0) == b"0"
    assert b.decrypt(*m1) == b"1"


def test_replay_rejected():
    a, b = pair()
    m = a.encrypt(b"once")
    b.decrypt(*m)
    with pytest.raises(RatchetError):
        b.decrypt(*m)


@pytest.mark.parametrize("pos", [0, 1, 40, 1300, -1])
def test_tampered_header_leaves_state_intact(pos):
    a, b = pair()
    send(a, b, b"first")
    header, ct = a.encrypt(b"second")
    bad = bytearray(header)
    bad[pos] ^= 1
    with pytest.raises(RatchetError):
        b.decrypt(bytes(bad), ct)
    assert b.decrypt(header, ct) == b"second"


def test_tampered_body_and_wrong_ad():
    a, b = pair()
    header, ct = a.encrypt(b"x", ad=b"alice|bob")
    with pytest.raises(RatchetError):
        b.decrypt(header, ct[:-1] + bytes([ct[-1] ^ 1]), ad=b"alice|bob")
    with pytest.raises(RatchetError):
        b.decrypt(header, ct, ad=b"alice|eve")
    assert b.decrypt(header, ct, ad=b"alice|bob") == b"x"


def test_skip_limit():
    a, b = pair()
    send(a, b, b"start")
    for _ in range(MAX_SKIP + 1):
        a.encrypt(b"lost")
    with pytest.raises(RatchetError):
        b.decrypt(*a.encrypt(b"too far"))


def test_recovery_after_state_theft():
    """A passive thief follows every message until fresh keys lock them out."""
    a, b = pair()
    send(a, b, b"hi")
    thief = Session(b._s.clone())
    send(b, a, b"reply")

    exposed = a.encrypt(b"still exposed")  # uses the stolen ratchet key
    assert b.decrypt(*exposed) == thief.decrypt(*exposed) == b"still exposed"

    send(b, a, b"heal")
    healed = a.encrypt(b"healed")
    assert b.decrypt(*healed) == b"healed"
    with pytest.raises(RatchetError):
        thief.decrypt(*healed)


def test_stolen_state_cannot_read_earlier_message():
    a, b = pair()
    old = a.encrypt(b"past")
    b.decrypt(*old)
    with pytest.raises(RatchetError):
        Session(b._s.clone()).decrypt(*old)


@pytest.mark.parametrize("header", [b"", b"\x01" * 10, b"\x02" * HEADER_LEN])
def test_malformed_header(header):
    _, b = pair()
    with pytest.raises(RatchetError):
        b.decrypt(header, b"x" * 32)


def test_invalid_peer_key():
    with pytest.raises(RatchetError):
        Session.initiator(os.urandom(32), bytes(32), bytes(10))


def test_session_cannot_be_copied_or_pickled():
    a, _ = pair()
    for clone in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            clone(a)


def test_concurrent_encrypt_never_repeats_a_counter():
    a, b = pair()
    with ThreadPoolExecutor(8) as pool:
        out = list(pool.map(lambda _: a.encrypt(b"m"), range(200)))
    assert sorted(Header.decode(h).n for h, _ in out) == list(range(200))
    assert all(b.decrypt(*m) == b"m" for m in out)
