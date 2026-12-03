"""Post-quantum cryptography tests: ML-KEM, ML-DSA, SLH-DSA, interoperability, and keystore."""

from pathlib import Path
import pytest
import pqcrypto.kem.ml_kem_768 as pq_kem768
import pqcrypto.kem.ml_kem_1024 as pq_kem1024
import pqcrypto.sign.ml_dsa_65 as pq_dsa65
import pqcrypto.sign.ml_dsa_87 as pq_dsa87

from config.algorithms import KEMAlgorithm, SignatureAlgorithm
from pqc.ml_dsa import generate_mldsa_keypair, sign_mldsa, verify_mldsa
from pqc.ml_kem import decapsulate, encapsulate, generate_mlkem_keypair
from pqc.pqc_manager import PQCKeyManager
from pqc.slh_dsa import generate_slhdsa_keypair, sign_slhdsa, verify_slhdsa
from security.integrity import sign_file_detached, verify_file_detached


@pytest.mark.parametrize(
    "alg,pq_mod",
    [
        (KEMAlgorithm.ML_KEM_768, pq_kem768),
        (KEMAlgorithm.ML_KEM_1024, pq_kem1024),
    ],
)
def test_mlkem_roundtrip_and_cross_library_interop(alg: KEMAlgorithm, pq_mod):
    kp = generate_mlkem_keypair(alg)
    ct, ss1 = encapsulate(alg, kp.public_key)
    ss2 = decapsulate(alg, kp.private_key, ct)
    assert ss1 == ss2
    assert len(ss1) == 32

    # Interoperability: pqcrypto encapsulates -> cryptography decapsulates
    ct_pq, ss_pq = pq_mod.encaps(kp.public_key)
    ss_dec = decapsulate(alg, kp.private_key, ct_pq)
    assert ss_pq == ss_dec

    # Interoperability: cryptography encapsulates -> pqcrypto decapsulates
    pk_pq, sk_pq = pq_mod.keygen()
    ct_c, ss_c = encapsulate(alg, bytes(pk_pq))
    assert bytes(pq_mod.decaps(sk_pq, ct_c)) == ss_c


@pytest.mark.parametrize(
    "alg,pq_mod",
    [
        (SignatureAlgorithm.ML_DSA_65, pq_dsa65),
        (SignatureAlgorithm.ML_DSA_87, pq_dsa87),
    ],
)
def test_mldsa_sign_verify_and_interop(alg: SignatureAlgorithm, pq_mod):
    kp = generate_mldsa_keypair(alg)
    msg = b"QuantumShield FIPS 204 ML-DSA message"
    sig = sign_mldsa(alg, kp.private_key, msg)
    assert verify_mldsa(alg, kp.public_key, msg, sig)
    assert not verify_mldsa(alg, kp.public_key, msg + b"x", sig)

    # Flip a byte in signature
    bad_sig = bytearray(sig)
    bad_sig[10] ^= 0xFF
    assert not verify_mldsa(alg, kp.public_key, msg, bytes(bad_sig))

    # Cross-library verification with pqcrypto
    pq_mod.verify(kp.public_key, msg, sig)


@pytest.mark.parametrize(
    "alg",
    [
        SignatureAlgorithm.SLH_DSA_SHAKE_128F,
        SignatureAlgorithm.SLH_DSA_SHA2_128F,
    ],
)
def test_slhdsa_sign_and_verify(alg: SignatureAlgorithm):
    kp = generate_slhdsa_keypair(alg)
    msg = b"QuantumShield FIPS 205 SLH-DSA message"
    sig = sign_slhdsa(alg, kp.private_key, msg)
    assert verify_slhdsa(alg, kp.public_key, msg, sig)
    assert not verify_slhdsa(alg, kp.public_key, b"tampered", sig)


def test_pqc_keystore_and_detached_file_signing(tmp_path: Path, fast_argon2):
    mgr = PQCKeyManager(keystore_dir=tmp_path, argon2_params=fast_argon2)
    pub_k, priv_k, bundle_k = mgr.create_kem_keypair("alice", "KeyStore!Pass2026", KEMAlgorithm.ML_KEM_768)
    assert pub_k.is_file() and priv_k.is_file()
    loaded_pub = mgr.load_public_key(pub_k)
    assert loaded_pub.public_key == bundle_k.public_key

    ktype, alg_name, priv_raw, _ = mgr.load_private_key(priv_k, "KeyStore!Pass2026")
    assert ktype == "KEM" and alg_name == "ML-KEM-768" and len(priv_raw) == 64

    with pytest.raises(ValueError, match="wrong password"):
        mgr.load_private_key(priv_k, "WrongKeystorePass!")

    # Signing keypair + detached .qssig file verification
    pub_s, priv_s, bundle_s = mgr.create_signing_keypair("signer", "SignKey!Pass2026", SignatureAlgorithm.ML_DSA_65)
    _, alg_s, spriv, _ = mgr.load_private_key(priv_s, "SignKey!Pass2026")
    doc = tmp_path / "release.zip"
    doc.write_bytes(b"binary release contents")
    sig_path = sign_file_detached(doc, spriv, SignatureAlgorithm(alg_s))
    ok, _ = verify_file_detached(doc, sig_path, bundle_s.public_key)
    assert ok

    doc.write_bytes(b"tampered release contents")
    ok_bad, _ = verify_file_detached(doc, sig_path, bundle_s.public_key)
    assert not ok_bad
