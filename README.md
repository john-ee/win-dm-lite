# MDM Server

Custom Windows MDM server implementing MS-MDE2 enrollment and OMA-DM device management over CSP.

**Untested for now - still under construction**

## Stack
- **Python 3.12** + **FastAPI** — HTTP layer
- **lxml** — SyncML / SOAP XML parsing and generation
- **cryptography (PyCA)** — Mini CA, CSR signing, certificate management
- **SQLAlchemy async** + **SQLite** — Device registry and policy store
- **uvicorn** — ASGI server

## Project Structure

```
mdm-server/
├── main.py                        # App entry point, startup hooks
├── config.py                      # Settings from .env
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── core/
│   ├── ca.py                      # Mini CA — generates CA, signs device CSRs
│   ├── syncml.py                  # OMA-DM SyncML parser + response builder
│   └── wstrust.py                 # WS-Trust / MS-MDE2 SOAP helpers
├── endpoints/
│   ├── discovery.py               # /EnrollmentServer/Discovery.svc   (Step 1)
│   ├── policy.py                  # /EnrollmentServer/Policy.svc       (Step 2)
│   ├── enrollment.py              # /EnrollmentServer/Enrollment.svc   (Step 3)
│   └── management.py              # /ManagementServer/MDM.svc          (OMA-DM)
├── db/
│   ├── models.py                  # Device, Policy, DevicePolicy, SyncSession
│   └── store.py                   # Async DB helpers
├── certs/                         # CA + TLS certs (git-ignored)
└── tests/
    └── test_syncml.py
```

## Quick Start

### 1. Install dependencies
```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure
```bash
cp .env.example .env
# Edit MDM_SERVER_FQDN and other settings
```

### 3. Generate TLS cert (dev self-signed)
```bash
mkdir -p certs
openssl req -x509 -newkey rsa:4096 -keyout certs/server.key \
  -out certs/server.crt -days 365 -nodes \
  -subj "/CN=mdm.yourdomain.com"
```

### 4. Run (dev — HTTP)
```bash
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

### 5. Run (production — HTTPS)
```bash
uvicorn main:app --host 0.0.0.0 --port 443 \
  --ssl-keyfile ./certs/server.key \
  --ssl-certfile ./certs/server.crt
```

### 6. Docker
```bash
docker-compose up -d
```

## Enrollment Flow

```
Windows Device                        MDM Server
     │                                     │
     │── POST /Discovery.svc ─────────────►│  "Where are your endpoints?"
     │◄─ Policy + Enrollment URLs ─────────│
     │                                     │
     │── POST /Policy.svc ────────────────►│  "What cert policy?"
     │◄─ Key size, algorithm ──────────────│
     │                                     │
     │  [Device generates RSA-2048 CSR]    │
     │                                     │
     │── POST /Enrollment.svc ────────────►│  CSR inside WS-Trust SOAP
     │◄─ Signed cert + provisioning XML ───│  CA signs CSR, returns cert
     │                                     │
     │  [Device installs cert, schedules sync]
     │                                     │
     │── POST /ManagementServer/MDM.svc ──►│  OMA-DM SyncML (every 8h)
     │◄─ CSP Replace commands ─────────────│  Policies pushed here
```

## Pushing a CSP Policy

Insert a policy row and assign it to a device — it will be pushed on the next sync:

```python
# Example: disable Windows Update auto-update
policy = Policy(
    name="DisableAutoUpdate",
    csp_uri="./Device/Vendor/MSFT/Policy/Config/Update/AllowAutoUpdate",
    value="0",
    format="int",
    description="Disable automatic Windows Update installation",
)
```

## Distributing the CA Certificate

After first run, `certs/ca.crt` is your root CA. Devices must trust it before enrollment.

Options:
- GPO: `Computer Config → Windows Settings → Security Settings → Public Key Policies`
- Provisioning package (`.ppkg`) via Windows Configuration Designer
- Manual: `certlm.msc` → Trusted Root CAs → Import

## Key References
- [MS-MDE2] https://docs.microsoft.com/openspecs/windows_protocols/ms-mde2
- [MS-MDM]  https://docs.microsoft.com/openspecs/windows_protocols/ms-mdm
- CSP reference: https://docs.microsoft.com/windows/client-management/mdm/configuration-service-provider-reference
