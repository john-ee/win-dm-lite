"""
endpoints/management.py — /ManagementServer/MDM.svc

The ongoing OMA-DM management endpoint.

Windows calls this endpoint on its own schedule (default: every 8 hours,
configurable via CSP). Each call is a full OMA-DM SyncML session:

  Device sends:  SyncML with Alert (session open) + any Results/Status
  Server responds: SyncML with pending Replace/Add/Get commands

This is where CSP policies are actually pushed to the device.
"""

import logging
from fastapi import APIRouter, Request, Response

from core.syncml import (
    parse_syncml, SyncMLResponse,
    STATUS_OK, ALERT_CLIENT_INITIATED_MGMT,
)
from db.store import get_device, touch_device, get_pending_policies, log_sync_session
from config import MANAGEMENT_URL, settings

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/ManagementServer/MDM.svc")
async def management(request: Request) -> Response:
    body = await request.body()

    # 1. Parse the incoming SyncML
    try:
        session = parse_syncml(body)
    except Exception as e:
        logger.error(f"SyncML parse error: {e}")
        return Response(status_code=400, content="Invalid SyncML.")

    device_id  = session.device_id
    session_id = session.session_id
    msg_id     = session.msg_id

    logger.info(f"OMA-DM sync: device={device_id} session={session_id} msg={msg_id}")

    # 2. Update device last-seen
    await touch_device(device_id)

    # 3. Build the server response
    resp = SyncMLResponse(
        session_id=session_id,
        msg_id=str(int(msg_id) + 1),
        server_uri=MANAGEMENT_URL,
        device_uri=device_id,
    )

    # Acknowledge the SyncHdr
    resp.add_status(cmd_ref="0", cmd="SyncHdr", status_code=STATUS_OK)

    # Acknowledge each device command
    for cmd in session.commands:
        resp.add_status(cmd_ref=cmd.cmd_id, cmd=cmd.cmd_type, status_code=STATUS_OK)
        if cmd.cmd_type == "Alert":
            logger.info(f"  Alert code: {cmd.alert_code}")

    # 4. Push any pending CSP policies to this device
    pending = await get_pending_policies(device_id)
    for policy in pending:
        logger.info(f"  Pushing policy: {policy.name} → {policy.csp_uri}")
        resp.replace(uri=policy.csp_uri, data=policy.value, fmt=policy.format)

    # 5. Log the session
    await log_sync_session(
        device_id=device_id,
        session_id=session_id,
        msg_id=msg_id,
        commands_sent=len(pending),
    )

    return Response(
        content=resp.build(),
        media_type="application/vnd.syncml.dm+xml; charset=utf-8",
    )
