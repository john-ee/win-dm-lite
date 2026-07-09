"""
endpoints/policy.py — /EnrollmentServer/Policy.svc

Step 2 of MS-MDE2 enrollment.
Windows asks for the certificate policy (key length, algorithm, etc.)
before generating its CSR.
"""

import logging
from fastapi import APIRouter, Request, Response
from core.wstrust import build_policy_response

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/EnrollmentServer/Policy.svc")
async def policy(request: Request) -> Response:
    logger.info("Policy request received.")
    return Response(
        content=build_policy_response(),
        media_type="application/soap+xml; charset=utf-8",
    )
