"""
endpoints/management.py — /ManagementServer/MDM.svc

Ongoing OMA-DM management endpoint.

Session flow:
  1. Validate device is enrolled
  2. Parse Status blocks from previous session → mark policies applied/failed
  3. Query pending DeviceBaseline rows ordered by BaselinePolicy.order
  4. Push each as a SyncML Replace command
  5. Track CmdID → baseline_policy_id map in app.state for next session
  6. Log the session
"""

import logging
from fastapi import APIRouter, Request, Response

from core.syncml import (
    parse_syncml,
    parse_status_blocks,
    SyncMLResponse,
    STATUS_OK,
)
from db.store import (
    is_device_enrolled,
    touch_device,
    get_pending_baseline_assignments,
    mark_baseline_policy_applied,
    mark_baseline_policy_failed,
    mark_baseline_policy_pushed,
    log_sync_session,
)
from config import MANAGEMENT_URL

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post("/ManagementServer/MDM.svc")
async def management(request: Request) -> Response:
    body = await request.body()

    # 1. Parse incoming SyncML
    try:
        session = parse_syncml(body)
    except Exception as e:
        logger.error(f"SyncML parse error: {e}", exc_info=True)
        return Response(status_code=400, content="Invalid SyncML.")

    device_id  = session.device_id
    session_id = session.session_id
    msg_id     = session.msg_id

    logger.info(f"OMA-DM sync: device={device_id} session={session_id} msg={msg_id}")

    # 2. Validate the device is enrolled
    if not await is_device_enrolled(device_id):
        logger.warning(f"Sync rejected — device not enrolled: {device_id}")
        return Response(status_code=403, content="Device not enrolled.")

    await touch_device(device_id)

    # 3. Process Status blocks from the previous session.
    #    Windows sends one Status block per command the server issued last time.
    #    Match against the CmdID → baseline_policy_id map saved last session.
    status_blocks = parse_status_blocks(body)
    if status_blocks:
        cmd_policy_map = request.app.state.cmd_policy_map.get(device_id, {})
        for status in status_blocks:
            baseline_policy_id = cmd_policy_map.get(status.cmd_ref)
            if baseline_policy_id is None:
                continue  # Not a baseline policy command
            if status.status_code in ("200", "202"):
                logger.info(
                    f"  CSP applied — policy_id={baseline_policy_id} "
                    f"device={device_id} status={status.status_code}"
                )
                await mark_baseline_policy_applied(device_id, baseline_policy_id)
            else:
                logger.warning(
                    f"  CSP FAILED — policy_id={baseline_policy_id} "
                    f"device={device_id} status={status.status_code}"
                )
                await mark_baseline_policy_failed(
                    device_id, baseline_policy_id, failure_code=status.status_code
                )
        request.app.state.cmd_policy_map.pop(device_id, None)

    # 4. Build response
    resp = SyncMLResponse(
        session_id=session_id,
        msg_id=str(int(msg_id) + 1),
        server_uri=MANAGEMENT_URL,
        device_uri=device_id,
    )

    # Acknowledge SyncHdr
    resp.add_status(cmd_ref="0", cmd="SyncHdr", status_code=STATUS_OK)

    # Acknowledge device commands
    for cmd in session.commands:
        resp.add_status(cmd_ref=cmd.cmd_id, cmd=cmd.cmd_type, status_code=STATUS_OK)
        if cmd.cmd_type == "Alert":
            logger.info(f"  Alert: {cmd.alert_code}")

    # 5. Push pending baseline policies in order
    pending = await get_pending_baseline_assignments(device_id)
    cmd_policy_map = {}

    for assignment in pending:
        policy = assignment.baseline_policy
        logger.info(f"  Pushing [{policy.order}] {policy.name} → {policy.csp_uri}")
        resp.replace(uri=policy.csp_uri, data=policy.value, fmt=policy.format)

        # Track which CmdID carries which baseline_policy_id
        issued_cmd_id = str(resp._cmd_id - 1)
        cmd_policy_map[issued_cmd_id] = policy.id

        # Record push timestamp
        await mark_baseline_policy_pushed(device_id, policy.id)

    # Save CmdID map for next session's Status processing
    if cmd_policy_map:
        request.app.state.cmd_policy_map[device_id] = cmd_policy_map

    # 6. Log session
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
