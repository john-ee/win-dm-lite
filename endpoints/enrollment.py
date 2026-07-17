"""
endpoints/enrollment.py — /EnrollmentServer/Enrollment.svc

Step 3 (final) of MS-MDE2 enrollment.

After persisting the device, immediately assigns the active baseline so
the first OMA-DM sync pushes all pending CSPs without any manual intervention.
"""

import base64
import logging
import uuid
from fastapi import APIRouter, Request, Response
from core.wstrust import parse_enrollment_request, build_enrollment_response
from core.ca import ca
from db.store import upsert_device, assign_baseline_to_device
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
        logger.error(f"Failed to parse enrollment request: {e}", exc_info=True)
        return Response(status_code=400, content="Bad enrollment request.")

    csr_b64     = parsed["csr_b64"]
    username    = parsed["username"]
    device_name = parsed["device_name"]
    hw_dev_id   = parsed["hw_dev_id"]

    logger.info(f"  Username:    {username}")
    logger.info(f"  Device name: {device_name}")
    logger.info(f"  Device type: {parsed['device_type']}")
    logger.info(f"  HWDevID:     {hw_dev_id or 'NOT PROVIDED'}")

    # 2. Resolve stable device ID.
    #    HWDevID is stable across re-enrollments — same hardware, same row.
    #    Fall back to UUID only if Windows didn't send HWDevID (rare).
    if hw_dev_id:
        device_id = hw_dev_id
    else:
        device_id = str(uuid.uuid4())
        logger.warning(
            f"HWDevID not present for '{device_name}'. "
            f"Assigned UUID {device_id}. Re-enrollment will create a new record."
        )

    # 3. Decode the CSR (Windows sends base64 DER; cryptography lib expects PEM)
    try:
        csr_der = base64.b64decode(csr_b64)
        csr_pem = (
            b"-----BEGIN CERTIFICATE REQUEST-----\n"
            + base64.b64encode(csr_der)
            + b"\n-----END CERTIFICATE REQUEST-----\n"
        )
    except Exception as e:
        logger.error(f"CSR decode failed for '{device_name}': {e}", exc_info=True)
        return Response(status_code=400, content="Invalid CSR encoding.")

    # 4. Sign the CSR
    try:
        signed_cert_pem = ca.sign_csr(csr_pem, device_id)
    except Exception as e:
        logger.error(f"CSR signing failed for '{device_name}': {e}", exc_info=True)
        return Response(status_code=500, content="Certificate signing failed.")

    logger.info(f"  Issued device cert → device_id={device_id}")

    # 5. Persist device (upsert — re-enrollment updates existing row)
    await upsert_device(
        device_id=device_id,
        name=device_name,
        username=username,
        device_type=parsed["device_type"],
        os_edition=parsed["os_edition"],
    )

    # 6. Assign the active baseline.
    #    Creates a DeviceBaseline row (status=pending) for every
    #    BaselinePolicy in the active baseline. The first OMA-DM sync
    #    session picks these up and pushes them automatically.
    #    On re-enrollment, only missing rows are inserted — already-applied
    #    policies are not reset.
    assigned = await assign_baseline_to_device(device_id)
    logger.info(f"  Baseline assigned: {assigned} policies queued for first sync.")

    # 7. Build and return the SOAP enrollment response
    response_body = build_enrollment_response(
        signed_cert_pem=signed_cert_pem,
        ca_cert_b64=ca.ca_cert_der_b64(),
        management_url=MANAGEMENT_URL,
    )

    return Response(
        content=response_body,
        media_type="application/soap+xml; charset=utf-8",
    )
