"""
endpoints/discovery.py — /EnrollmentServer/Discovery.svc

Step 1 of MS-MDE2 enrollment.
Windows POSTs a SOAP request asking "where are your other endpoints?"
We respond with the Policy and Enrollment service URLs.
"""

import logging
from fastapi import APIRouter, Request, Response
from core.wstrust import parse_discovery_request, build_discovery_response
from config import POLICY_URL, ENROLLMENT_URL, DISCOVERY_URL

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/EnrollmentServer/Discovery.svc")
async def discovery(request: Request) -> Response:
    body = await request.body()
    logger.info("Discovery request received.")

    try:
        parsed = parse_discovery_request(body)
        logger.info(f"  Email/UPN: {parsed.get('email', 'unknown')}")
    except Exception as e:
        logger.warning(f"Could not parse discovery body: {e}")

    response_body = build_discovery_response(
        discovery_url=DISCOVERY_URL,
        policy_url=POLICY_URL,
        enrollment_url=ENROLLMENT_URL,
    )

    return Response(
        content=response_body,
        media_type="application/soap+xml; charset=utf-8",
    )
