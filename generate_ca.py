#!/usr/bin/env python3
"""
generate_ca.py
Sinh cặp khóa RSA-4096 và tạo chứng thư X.509 self-signed cho Root CA.
"""

import os
import datetime
from getpass import getpass

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

# ─────────────────────────────────────────────
# CẤU HÌNH
# ─────────────────────────────────────────────
CA_SUBJECT = {
    "country":      "VN",
    "state":        "Ho Chi Minh",
    "org":          "A",
    "org_unit":     "IT Department",
    "common_name":  "A Root CA",
}

VALIDITY_YEARS   = 10
KEY_SIZE         = 4096
PUBLIC_EXPONENT  = 65537

OUTPUT_KEY_FILE  = "root_ca.key.pem"   # private key (mã hóa bằng passphrase)
OUTPUT_CERT_FILE = "root_ca.cert.pem"  # chứng thư


# ─────────────────────────────────────────────
# BƯỚC 1: Sinh cặp khóa RSA-4096
# ─────────────────────────────────────────────
def generate_rsa_keypair() -> rsa.RSAPrivateKey:
    print("[1/4] Đang sinh cặp khóa RSA-4096 …", flush=True)
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE,
        backend=default_backend(),
    )
    print("      ✔ Sinh khóa thành công.\n")
    return private_key


# ─────────────────────────────────────────────
# BƯỚC 2: Tạo chứng thư X.509 self-signed
# ─────────────────────────────────────────────
def build_certificate(private_key: rsa.RSAPrivateKey) -> x509.Certificate:
    print("[2/4] Đang tạo chứng thư X.509 self-signed …", flush=True)

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME,             CA_SUBJECT["country"]),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME,   CA_SUBJECT["state"]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,        CA_SUBJECT["org"]),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, CA_SUBJECT["org_unit"]),
        x509.NameAttribute(NameOID.COMMON_NAME,              CA_SUBJECT["common_name"]),
    ])

    now         = datetime.datetime.now(datetime.timezone.utc)
    not_before  = now
    not_after   = now + datetime.timedelta(days=365 * VALIDITY_YEARS)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        # Basic Constraints: CA:TRUE (critical)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        # Key Usage: Certificate Sign + CRL Sign (critical)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,   # Certificate Sign
                crl_sign=True,        # CRL Sign
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        # Subject Key Identifier
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256(), default_backend())
    )

    print("      ✔ Tạo chứng thư thành công.\n")
    return cert


# ─────────────────────────────────────────────
# BƯỚC 3: Lưu private key và chứng thư ra file PEM
# ─────────────────────────────────────────────
def save_key(private_key: rsa.RSAPrivateKey, passphrase: bytes, path: str) -> None:
    pem_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    with open(path, "wb") as f:
        f.write(pem_key)
    os.chmod(path, 0o600)   # chỉ owner đọc được


def save_cert(cert: x509.Certificate, path: str) -> None:
    pem_cert = cert.public_bytes(serialization.Encoding.PEM)
    with open(path, "wb") as f:
        f.write(pem_cert)


# ─────────────────────────────────────────────
# BƯỚC 4: In thông tin chứng thư
# ─────────────────────────────────────────────
def print_cert_info(cert: x509.Certificate) -> None:
    pub_key = cert.public_key()
    pub_numbers = pub_key.public_key().public_numbers() if hasattr(pub_key, "public_key") else pub_key.public_numbers()

    # Key Usage extension
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    key_usages = []
    if ku.key_cert_sign:   key_usages.append("Certificate Sign")
    if ku.crl_sign:        key_usages.append("CRL Sign")
    if ku.digital_signature: key_usages.append("Digital Signature")

    # Basic Constraints
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value

    print("=" * 60)
    print("         THÔNG TIN CHỨNG THƯ ROOT CA")
    print("=" * 60)
    print(f"  Serial Number  : {cert.serial_number}")
    print(f"  Subject        : {cert.subject.rfc4514_string()}")
    print(f"  Issuer         : {cert.issuer.rfc4514_string()}")
    print(f"  Not Before     : {cert.not_valid_before_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"  Not After      : {cert.not_valid_after_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"  Validity       : {VALIDITY_YEARS} năm")
    print(f"  Signature Alg  : {cert.signature_hash_algorithm.name.upper()} with RSA")
    print(f"  Public Key     : RSA {pub_key.key_size} bit")
    print(f"  Public Exponent: {pub_numbers.e}")
    print(f"  Basic Constr.  : CA={bc.ca}, PathLength={bc.path_length}")
    print(f"  Key Usage      : {', '.join(key_usages)}")
    print("=" * 60)


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main() -> None:
    print("\n╔══════════════════════════════════════════════╗")
    print("║         Root CA Generator — RSA-4096         ║")
    print("╚══════════════════════════════════════════════╝\n")

    # Nhập passphrase để mã hóa private key
    while True:
        passphrase = getpass("Nhập passphrase để mã hóa private key: ").encode()
        confirm    = getpass("Xác nhận passphrase: ").encode()
        if passphrase == confirm:
            break
        print("  ✘ Passphrase không khớp, thử lại.\n")

    # Sinh khóa
    private_key = generate_rsa_keypair()

    # Tạo chứng thư
    cert = build_certificate(private_key)

    # Lưu file
    print("[3/4] Đang lưu file PEM …")
    save_key(private_key, passphrase, OUTPUT_KEY_FILE)
    save_cert(cert, OUTPUT_CERT_FILE)
    print(f"      ✔ Private key → {OUTPUT_KEY_FILE}  (chmod 600)")
    print(f"      ✔ Chứng thư   → {OUTPUT_CERT_FILE}\n")

    # In thông tin
    print("[4/4] Thông tin chứng thư:\n")
    print_cert_info(cert)
    print(f"\nHoàn tất! Các file đã được lưu tại thư mục hiện tại.\n")


if __name__ == "__main__":
    main()
