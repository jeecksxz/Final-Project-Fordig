# ======================================================================
# UNIT TEST MODUL 2 - PROTECT
# Menguji hash chain, head bertanda tangan, Merkle tree, dan tanda tangan.
# Jalankan: pytest tests/ -v
# ======================================================================
import json
import os
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import protect
from app.core import GENESIS, Paths


# Folder data sementara yang bersih untuk setiap test
@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path).ensure()
    protect.server_key(p)
    return p


# User palsu dengan kunci Ed25519 sendiri
@pytest.fixture
def user():
    return {"username": "examiner1", "role": "examiner", "key": Ed25519PrivateKey.generate()}


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


# Entri pertama harus menunjuk ke genesis (64 angka nol) dan seq 1
def test_entri_pertama_pakai_genesis(paths, user):
    e = protect.append_custody("case_open", user, "FD-01", paths=paths)
    assert e["seq"] == 1
    assert e["prev_hash"] == GENESIS


# Setiap entri menyimpan hash entri sebelumnya
def test_entri_saling_terhubung(paths, user):
    e1 = protect.append_custody("case_open", user, "FD-01", paths=paths)
    e2 = protect.append_custody("review", user, "FD-01", paths=paths)
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e2["seq"] == 2


# Mengubah satu field membuat hash tidak cocok lagi
def test_hash_berubah_jika_field_diubah(paths, user):
    e = protect.append_custody("case_open", user, "FD-01", details={"title": "asli"}, paths=paths)
    e["details"]["title"] = "palsu"
    assert protect.entry_hash(e) != e["entry_hash"]


# Tanda tangan pelaku valid untuk hash asli dan gagal untuk hash lain
def test_tanda_tangan_pelaku(paths, user):
    e = protect.append_custody("case_open", user, "FD-01", paths=paths)
    pub = protect.pub_hex(user["key"].public_key())
    assert protect.verify_sig(pub, e["sig"], bytes.fromhex(e["entry_hash"]))
    assert not protect.verify_sig(pub, e["sig"], bytes.fromhex("ab" * 32))


# Head ditandatangani server dan cocok dengan entri terakhir
def test_head_ditandatangani(paths, user):
    e = protect.append_custody("case_open", user, "FD-01", paths=paths)
    head = protect.read_head(paths)
    assert protect.head_signature_ok(head, paths)
    assert head["chain"] == {"len": 1, "head": e["entry_hash"]}


# Head yang dipalsukan membuat penulisan berikutnya ditolak
def test_append_ditolak_jika_head_dipalsukan(paths, user):
    protect.append_custody("case_open", user, "FD-01", paths=paths)
    head = json.loads(paths.head.read_text())
    head["chain"]["len"] = 99
    paths.head.write_text(json.dumps(head))
    with pytest.raises(protect.ChainError):
        protect.append_custody("review", user, "FD-01", paths=paths)


# Entri terakhir yang diubah dan dihitung ulang tetap ketahuan lewat head
def test_append_ditolak_jika_chain_dihitung_ulang(paths, user):
    protect.append_custody("case_open", user, "FD-01", paths=paths)
    protect.append_custody("review", user, "FD-01", paths=paths)
    entries = lines(paths.chain)
    entries[-1]["details"] = {"note": "diubah"}
    entries[-1]["entry_hash"] = protect.entry_hash(entries[-1])
    paths.chain.write_text("\n".join(json.dumps(x) for x in entries) + "\n")
    with pytest.raises(protect.ChainError):
        protect.append_custody("review", user, "FD-01", paths=paths)


# Audit log juga berantai
def test_audit_berantai(paths):
    a1 = protect.append_audit("examiner1", "login", paths=paths)
    a2 = protect.append_audit("examiner1", "view_case", "FD-01", paths=paths)
    assert a1["prev_hash"] == GENESIS
    assert a2["prev_hash"] == a1["entry_hash"]


# Merkle root sama untuk isi sama, dan berubah kalau 1 byte diubah
def test_merkle_root(tmp_path):
    f = tmp_path / "bukti.bin"
    data = bytearray(os.urandom(10000))
    f.write_bytes(bytes(data))
    leaves = protect.merkle_leaves(f)
    root = protect.merkle_root(leaves)
    assert len(leaves) == 3
    assert protect.merkle_root(protect.merkle_leaves(f)) == root
    data[5000] ^= 0xFF
    f.write_bytes(bytes(data))
    leaves2 = protect.merkle_leaves(f)
    assert protect.merkle_root(leaves2) != root
    assert [i for i in range(3) if leaves[i] != leaves2[i]] == [1]


# Waktu dari TSA bisa memakai pecahan detik, harus tetap terbaca
def test_parse_waktu_tsa():
    assert protect.parse_tsa_time("Time stamp: Dec 17 23:06:30.76 2026 GMT") == "2026-12-17T23:06:30Z"
    assert protect.parse_tsa_time("Time stamp: Dec  7 03:06:30 2026 GMT") == "2026-12-07T03:06:30Z"
    assert protect.parse_tsa_time("tidak ada waktu") is None