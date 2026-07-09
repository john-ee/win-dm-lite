"""
tests/test_syncml.py — Unit tests for SyncML parser and builder.
Run with: pytest tests/
"""

import pytest
from core.syncml import parse_syncml, SyncMLResponse, STATUS_OK


SAMPLE_SYNCML = b"""<?xml version="1.0" encoding="UTF-8"?>
<SyncML xmlns="SYNCML:SYNCML1.2">
  <SyncHdr>
    <VerDTD>1.2</VerDTD>
    <VerProto>DM/1.2</VerProto>
    <SessionID>1</SessionID>
    <MsgID>1</MsgID>
    <Target><LocURI>https://mdm.example.com/ManagementServer/MDM.svc</LocURI></Target>
    <Source><LocURI>urn:device:TEST-DEVICE-001</LocURI></Source>
  </SyncHdr>
  <SyncBody>
    <Alert>
      <CmdID>1</CmdID>
      <Data>1201</Data>
    </Alert>
    <Final/>
  </SyncBody>
</SyncML>"""


def test_parse_syncml_header():
    session = parse_syncml(SAMPLE_SYNCML)
    assert session.session_id == "1"
    assert session.msg_id == "1"
    assert session.device_id == "urn:device:TEST-DEVICE-001"


def test_parse_syncml_alert():
    session = parse_syncml(SAMPLE_SYNCML)
    assert len(session.commands) == 1
    cmd = session.commands[0]
    assert cmd.cmd_type == "Alert"
    assert cmd.alert_code == "1201"


def test_build_replace():
    xml = (
        SyncMLResponse(
            session_id="1", msg_id="2",
            server_uri="https://mdm.example.com/ManagementServer/MDM.svc",
            device_uri="urn:device:TEST-DEVICE-001",
        )
        .add_status(cmd_ref="0", cmd="SyncHdr", status_code=STATUS_OK)
        .replace(
            uri="./Device/Vendor/MSFT/Policy/Config/Update/AllowAutoUpdate",
            data="0",
            fmt="int",
        )
        .build()
    )
    assert b"Replace" in xml
    assert b"AllowAutoUpdate" in xml
    assert b"<Data>0</Data>" in xml


def test_cmd_id_increments():
    resp = SyncMLResponse(
        session_id="1", msg_id="2",
        server_uri="https://s", device_uri="https://d",
    )
    resp.add_status(cmd_ref="0", cmd="SyncHdr")
    resp.replace(uri="./test/uri", data="1", fmt="int")
    resp.replace(uri="./test/uri2", data="2", fmt="int")
    xml = resp.build()
    # CmdIDs 1, 2, 3 must all appear
    assert b"<CmdID>1</CmdID>" in xml
    assert b"<CmdID>2</CmdID>" in xml
    assert b"<CmdID>3</CmdID>" in xml
