"""Lab PKI: root CA, intermediate CA, and a leaf per scenario. Runs once per lab volume; existing files are kept.

Usage: python gen_certs.py <out-dir>
Writes ca.pem (pass to cipheraudit --ca-bundle), <scenario>.crt / <scenario>.key, and DH parameter files.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NOW = datetime.now(UTC)

_SHA256_RSA_ALG_DER = bytes.fromhex("300d06092a864886f70d01010b0500")
_SHA1_RSA_ALG_DER = bytes.fromhex("300d06092a864886f70d0101050500")


@dataclass(frozen=True)
class Leaf:
    name: str  # scenario host name on the lab network, also default SAN
    not_before: datetime = NOW - timedelta(days=1)
    not_after: datetime = NOW + timedelta(days=365)
    self_signed: bool = False  # not issued by the lab CA
    san: str | None = None
    key_bits: int = 2048
    sha1: bool = False
    use_intermediate: bool = False


LEAVES = [
    Leaf("s01"),
    Leaf("s02"),
    Leaf("s03"),
    Leaf("s04"),
    Leaf("s05"),
    Leaf("s06"),
    Leaf("s07"),
    Leaf("s08"),
    Leaf("s09", NOW - timedelta(days=400), NOW - timedelta(days=30)),  # expired
    Leaf("s10", self_signed=True),
    Leaf("s11", san="other.lab"),  # hostname mismatch
    Leaf("s12", use_intermediate=True),  # signed by intermediate CA; leaf-only cert triggers incomplete chain
    Leaf("s13", key_bits=1024),  # weak RSA key
    Leaf("s14", sha1=True),  # SHA-1 signed leaf
    Leaf("s15a"),
    Leaf("s15b"),
    Leaf("s16"),
    Leaf("s17"),
    Leaf("s18"),
    Leaf("s19"),
    Leaf("s20"),
    Leaf("study_a"),
    Leaf("study_b"),
]

# Fixed MODP groups (checked to be safe primes) so DH parameters need no slow generation:
# RFC 2409 group 2 (1024-bit, S07 weak DH) and RFC 3526 group 14 (2048-bit).
DH_PRIMES = {
    "dh1024.pem": "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
                  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    "dh2048.pem": "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
                  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
                  "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
                  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
                  "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
}


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CipherAudit Lab"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _write_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _sign_sha1_rsa(builder: x509.CertificateBuilder, issuer_key: rsa.RSAPrivateKey) -> x509.Certificate:
    """Issue a SHA-1 signed certificate when cryptography 46+ blocks CertificateBuilder.sign(..., SHA1)."""
    proto = builder.sign(issuer_key, hashes.SHA256())
    tbs = proto.tbs_certificate_bytes.replace(_SHA256_RSA_ALG_DER, _SHA1_RSA_ALG_DER, 1)
    signature = issuer_key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    bit_payload = b"\x00" + signature
    bit_string = b"\x03" + _der_len(len(bit_payload)) + bit_payload
    body = tbs + _SHA1_RSA_ALG_DER + bit_string
    der = b"\x30" + _der_len(len(body)) + body
    return x509.load_der_x509_certificate(der)


def make_ca(out: Path) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("CipherAudit Lab Root CA")).issuer_name(_name("CipherAudit Lab Root CA"))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1000)).not_valid_after(NOW + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    (out / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(out / "ca.key", key)
    return cert, key


def make_intermediate_ca(
    out: Path, root: x509.Certificate, root_key: rsa.RSAPrivateKey
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("CipherAudit Lab Intermediate CA")).issuer_name(root.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=900)).not_valid_after(NOW + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    (out / "ca_inter.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_key(out / "ca_inter.key", key)
    return cert, key


def make_leaf(
    out: Path,
    leaf: Leaf,
    issuer_cert: x509.Certificate,
    issuer_key: rsa.RSAPrivateKey,
    *,
    filename: str | None = None,
) -> None:
    key = _key(leaf.key_bits)
    san_name = leaf.san or leaf.name
    issuer, signer = (_name(san_name), key) if leaf.self_signed else (issuer_cert.subject, issuer_key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(san_name)).issuer_name(issuer)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(leaf.not_before).not_valid_after(leaf.not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(san_name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
    )
    cert = _sign_sha1_rsa(builder, signer) if leaf.sha1 else builder.sign(signer, hashes.SHA256())
    stem = filename or leaf.name
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    (out / f"{stem}.crt").write_bytes(cert_pem)
    _write_key(out / f"{stem}.key", key)
    if leaf.use_intermediate:
        inter_pem = issuer_cert.public_bytes(serialization.Encoding.PEM)
        (out / f"{stem}_fullchain.crt").write_bytes(cert_pem + inter_pem)


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    if (out / "ca.pem").exists():
        ca = x509.load_pem_x509_certificate((out / "ca.pem").read_bytes())
        loaded = serialization.load_pem_private_key((out / "ca.key").read_bytes(), password=None)
        assert isinstance(loaded, rsa.RSAPrivateKey)
        ca_key = loaded
    else:
        ca, ca_key = make_ca(out)

    if (out / "ca_inter.pem").exists():
        inter = x509.load_pem_x509_certificate((out / "ca_inter.pem").read_bytes())
        loaded_inter = serialization.load_pem_private_key((out / "ca_inter.key").read_bytes(), password=None)
        assert isinstance(loaded_inter, rsa.RSAPrivateKey)
        inter_key = loaded_inter
    else:
        inter, inter_key = make_intermediate_ca(out, ca, ca_key)

    for leaf in LEAVES:
        if not (out / f"{leaf.name}.crt").exists():
            issuer_cert, issuer_key = (inter, inter_key) if leaf.use_intermediate else (ca, ca_key)
            make_leaf(out, leaf, issuer_cert, issuer_key)
            print(f"issued {leaf.name}: {leaf.not_before:%Y-%m-%d} .. {leaf.not_after:%Y-%m-%d}"
                  + (" (self-signed)" if leaf.self_signed else ""))
        if leaf.name in ("s09", "s10", "s11", "s12", "s13", "s14") and not (out / f"{leaf.name}_valid.crt").exists():
            make_leaf(out, Leaf(leaf.name), ca, ca_key, filename=f"{leaf.name}_valid")

    for filename, prime in DH_PRIMES.items():
        params = dh.DHParameterNumbers(int(prime, 16), 2).parameters()
        (out / filename).write_bytes(params.parameter_bytes(serialization.Encoding.PEM,
                                                            serialization.ParameterFormat.PKCS3))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
