"""
endpoints/enrollment.py — /EnrollmentServer/Enrollment.svc

Step 3 (and final) of MS-MDE2 enrollment — the hardest endpoint.

Windows sends:
  - A PKCS#10 CSR (base64, inside a WS-Trust BinarySecurityToken)
  - Device metadata (name, OS edition, type)

We respond with:
  - A signed device certificate
  - The CA certificate (for trust chain)
  - A provisioning XML blob pointing to our OMA-DM management URL
  - All wrapped in a WS-Trust RSTR SOAP response

After this call succeeds, Windows will:
  1. Install the device cert and CA cert
  2. Schedule OMA-DM sync sessions with our management endpoint
"""

import base64
import logging
import uuid
from fastapi import APIRouter, Request, Response
from core.wstrust import parse_enrollment_request, build_enrollment_response
from core.ca import ca
from db.store import upsert_device
from config import MANAGEMENT_URL

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/EnrollmentServer/Enrollment.svc")
async def enrollment(request: Request) -> Response:
    body = await request.body()
    logger.info("Enrollment request received.")

    # 1. Parse the WS-Trust SOAP request
    try:
        parsed = parse_enrollment_request(body)
    except Exception as e:
        logger.error(f"Failed to parse enrollment request: {e}")
        return Response(status_code=400, content=f"Bad enrollment request: {e}")

    csr_b64    = parsed["csr_b64"]
    username   = parsed["username"]
    device_name = parsed["device_name"]

    logger.info(f"  Username:    {username}")
    logger.info(f"  Device name: {device_name}")
    logger.info(f"  Device type: {parsed['device_type']}")

    # 2. Decode the CSR
    try:
        # Windows sends base64 DER; convert to PEM for cryptography lib
        csr_der = base64.b64decode(csr_b64)
        csr_pem = (
            b"-----BEGIN CERTIFICATE REQUEST-----\n"
            + base64.b64encode(csr_der)
            + b"\n-----END CERTIFICATE REQUEST-----\n"
        )
    except Exception as e:
        logger.error(f"CSR decode failed: {e}")
        return Response(status_code=400, content="Invalid CSR encoding.")

    # 3. Assign a stable device ID and sign the CSR
    device_id = str(uuid.uuid4())
    try:
        signed_cert_pem = ca.sign_csr(csr_pem, device_id)
    except Exception as e:
        logger.error(f"CSR signing failed: {e}")
        return Response(status_code=500, content="Certificate signing failed.")

    logger.info(f"  Issued device cert for device_id={device_id}")

    # 4. Persist device to database
    await upsert_device(
        device_id=device_id,
        name=device_name,
        username=username,
        device_type=parsed["device_type"],
        os_edition=parsed["os_edition"],
    )

    # 5. Build and return the SOAP enrollment response
    response_body = build_enrollment_response(
        signed_cert_pem=signed_cert_pem,
        ca_cert_b64=ca.ca_cert_der_b64(),
        management_url=MANAGEMENT_URL,
    )

    return Response(
        content=response_body,
        media_type="application/soap+xml; charset=utf-8",
    )
