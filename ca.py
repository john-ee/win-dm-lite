"""
core/ca.py — Mini Certificate Authority

Responsibilities:
  - Bootstrap a self-signed CA on first run (key + cert persisted to disk)
  - Sign device CSRs received during MS-MDE2 enrollment
  - Return PEM / DER / base64 certs for SOAP responses

Windows requires:
  - CA cert trusted on the device (push via GPO or provisioning package)
  - Device cert signed by this CA for all future OMA-DM sessions
"""

import datetime
import logging
import base64
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

from config import settings

logger = logging.getLogger(__name__)


class CertificateAuthority:
    def __init__(self):
        self._ca_key = None
        self._ca_cert = None

    # ------------------------------------------------------------------
    # Bootstrap
    # ------------------------------------------------------------------

    def initialize(self) -> None:
        """Load CA from disk, or generate a new one if absent."""
        key_path = Path(settings.ca_key_path)
        cert_path = Path(settings.ca_cert_path)

        if key_path.exists() and cert_path.exists():
            logger.info("Loading existing CA from disk.")
            self._load_ca(key_path, cert_path)
        else:
            logger.warning(
                "No CA found — generating a new one. "
                "Distribute certs/ca.crt to your devices before enrolling."
            )
            self._generate_ca(key_path, cert_path)

    def _load_ca(self, key_path: Path, cert_path: Path) -> None:
        with open(key_path, "rb") as f:
            self._ca_key = serialization.load_pem_private_key(
                f.read(), password=None, backend=default_backend()
            )
        with open(cert_path, "rb") as f:
            self._ca_cert = x509.load_pem_x509_certificate(
                f.read(), default_backend()
            )

    def _generate_ca(self, key_path: Path, cert_path: Path) -> None:
        key_path.parent.mkdir(parents=True, exist_ok=True)

        self._ca_key = rsa.generate_private_key(
            public_exponent=65537, key_size=4096, backend=default_backend()
        )

        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, settings.ca_common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, settings.ca_org),
        ])

        now = datetime.datetime.utcnow()
        self._ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=settings.ca_validity_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self._ca_key, hashes.SHA256(), default_backend())
        )

        with open(key_path, "wb") as f:
            f.write(self._ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        with open(cert_path, "wb") as f:
            f.write(self._ca_cert.public_bytes(serialization.Encoding.PEM))

        logger.info(f"CA generated → {key_path.parent}/ca.{{key,crt}}")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def sign_csr(self, csr_pem: bytes, device_id: str) -> bytes:
        """
        Sign a device CSR received during MS-MDE2 enrollment.

        Args:
            csr_pem:   PEM-encoded PKCS#10 CSR from the Windows MDM client
            device_id: Unique device identifier used as the certificate CN

        Returns:
            PEM-encoded signed device certificate
        """
        self._assert_ready()
        csr = x509.load_pem_x509_csr(csr_pem, default_backend())

        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid.")

        now = datetime.datetime.utcnow()
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, device_id),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, settings.ca_org),
        ])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(
                now + datetime.timedelta(days=settings.device_cert_validity_days)
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_encipherment=True,
                    content_commitment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(self._ca_key, hashes.SHA256(), default_backend())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    def ca_cert_pem(self) -> bytes:
        self._assert_ready()
        return self._ca_cert.public_bytes(serialization.Encoding.PEM)

    def ca_cert_der_b64(self) -> str:
        """Base64-encoded DER — used in SOAP enrollment responses."""
        self._assert_ready()
        der = self._ca_cert.public_bytes(serialization.Encoding.DER)
        return base64.b64encode(der).decode()

    def _assert_ready(self):
        if self._ca_key is None or self._ca_cert is None:
            raise RuntimeError("CA not initialized — call ca.initialize() at startup.")


# Module-level singleton imported by endpoints
ca = CertificateAuthority()
