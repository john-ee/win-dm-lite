from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    # Server
    mdm_server_host: str = "0.0.0.0"
    mdm_server_port: int = 443
    mdm_server_fqdn: str = "mdm.yourdomain.com"

    # TLS
    tls_cert_path: str = "./certs/server.crt"
    tls_key_path: str = "./certs/server.key"

    # CA
    ca_cert_path: str = "./certs/ca.crt"
    ca_key_path: str = "./certs/ca.key"
    ca_common_name: str = "MDM Root CA"
    ca_org: str = "Your Organization"
    ca_validity_days: int = 3650
    device_cert_validity_days: int = 365

    # Database
    database_url: str = "sqlite+aiosqlite:///./mdm.db"

    # OMA-DM
    sync_interval_minutes: int = 60

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()

# Derived URLs — computed from FQDN
DISCOVERY_URL = f"https://{settings.mdm_server_fqdn}/EnrollmentServer/Discovery.svc"
POLICY_URL = f"https://{settings.mdm_server_fqdn}/EnrollmentServer/Policy.svc"
ENROLLMENT_URL = f"https://{settings.mdm_server_fqdn}/EnrollmentServer/Enrollment.svc"
MANAGEMENT_URL = f"https://{settings.mdm_server_fqdn}/ManagementServer/MDM.svc"