from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """
    All settings are read from environment variables.
    Set them in docker-compose.yml (environment block) or in a .env file
    if running directly with Python.

    Required variables have no default and will cause a clear startup
    error if not set. Optional variables fall back to the listed default.
    """

    # ------------------------------------------------------------------
    # Required — must be set, no fallback
    # ------------------------------------------------------------------

    mdm_server_fqdn: str = Field(
        ...,
        description=(
            "FQDN of this MDM server, e.g. 'mdm.example.com' or 'win-dm-lite.local'. "
            "Used to build the four endpoint URLs sent to Windows during enrollment. "
            "Must match the CN of your TLS certificate exactly."
        )
    )

    ca_common_name: str = Field(
        ...,
        description=(
            "Common Name embedded in the auto-generated CA certificate. "
            "Shown in certlm.msc on enrolled devices under Trusted Root CAs. "
            "Example: 'Win DM Lite CA'"
        )
    )

    ca_org: str = Field(
        ...,
        description=(
            "Organization name embedded in CA and device certificates. "
            "Example: 'Acme Corp' or your own name."
        )
    )

    # ------------------------------------------------------------------
    # Optional — sensible defaults, override if needed
    # ------------------------------------------------------------------

    # CA paths — where the app saves and loads the CA it generates on first run
    ca_cert_path: str = Field(
        default="/app/certs/ca.crt",
        description="Path where the app writes/reads the CA certificate (PEM)."
    )
    ca_key_path: str = Field(
        default="/app/certs/ca.key",
        description="Path where the app writes/reads the CA private key (PEM)."
    )

    # CA lifetime
    ca_validity_days: int = Field(
        default=3650,
        description="CA certificate lifetime in days. Default is 10 years."
    )
    device_cert_validity_days: int = Field(
        default=365,
        description="Enrolled device certificate lifetime in days. Default is 1 year."
    )

    # Database
    database_url: str = Field(
        default="sqlite+aiosqlite:///./mdm.db",
        description=(
            "SQLAlchemy async database URL. "
            "Default is SQLite in the current directory. "
            "Override with a Postgres URL for production: "
            "postgresql+asyncpg://user:pass@host/db"
        )
    )

    # OMA-DM
    sync_interval_minutes: int = Field(
        default=60,
        description="Placeholder for future scheduled sync logic. Not enforced yet."
    )

    class Config:
        # Reads from a .env file when running directly with Python.
        # When running via Docker, environment variables from docker-compose
        # take priority and the .env file is ignored.
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()

# ------------------------------------------------------------------
# Endpoint URLs — built from FQDN, used throughout the app
# These are the URLs sent to Windows during enrollment.
# Windows will call these exact URLs for all future communication.
# ------------------------------------------------------------------
DISCOVERY_URL  = f"https://{settings.mdm_server_fqdn}/EnrollmentServer/Discovery.svc"
POLICY_URL     = f"https://{settings.mdm_server_fqdn}/EnrollmentServer/Policy.svc"
ENROLLMENT_URL = f"https://{settings.mdm_server_fqdn}/EnrollmentServer/Enrollment.svc"
MANAGEMENT_URL = f"https://{settings.mdm_server_fqdn}/ManagementServer/MDM.svc"
