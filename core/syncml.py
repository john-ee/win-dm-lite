"""
core/syncml.py — SyncML builder and parser

SyncML is the XML dialect used by OMA-DM for all management commands.
Windows sends SyncML in the body of POST requests to /ManagementServer/MDM.svc
and expects SyncML back.

Key OMA-DM commands:
  Add     — create a new CSP node
  Replace — update an existing CSP node  (most common for policy)
  Get     — read a CSP node value
  Delete  — remove a CSP node
  Alert   — device-initiated notification (session open, DM bootstrap, etc.)
  Results — response to a Get command

Reference: OMA-DM Protocol v1.2
"""

import logging
from dataclasses import dataclass, field
from lxml import etree

logger = logging.getLogger(__name__)

# OMA-DM XML namespace
NS = "SYNCML:SYNCML1.2"
NSMAP = {None: NS}

# Alert codes
ALERT_CLIENT_INITIATED_MGMT = "1201"
ALERT_SERVER_INITIATED_MGMT = "1200"
ALERT_NEXT_MESSAGE          = "1222"
ALERT_SESSION_ABORT         = "1223"

# Status codes
STATUS_OK            = "200"
STATUS_ACCEPTED      = "202"
STATUS_AUTH_REQUIRED = "401"
STATUS_NOT_FOUND     = "404"
STATUS_ERROR         = "500"


@dataclass
class SyncMLCommand:
    """Parsed representation of a single OMA-DM command."""
    cmd_type: str          # Add | Replace | Get | Delete | Alert | Exec
    cmd_id: str
    uri: str = ""
    data: str = ""
    meta_format: str = ""  # chr | int | bool | b64 | xml
    alert_code: str = ""


@dataclass
class SyncMLSession:
    """Parsed OMA-DM session from a device request."""
    session_id: str
    msg_id: str
    device_id: str
    commands: list[SyncMLCommand] = field(default_factory=list)


# ------------------------------------------------------------------
# Parser
# ------------------------------------------------------------------

def parse_syncml(body: bytes) -> SyncMLSession:
    """Parse a raw SyncML request body into a SyncMLSession."""
    root = etree.fromstring(body)
    ns = {"s": NS}

    def find(el, path):
        return el.find(path, namespaces=ns)

    def findtext(el, path, default=""):
        node = find(el, path)
        return (node.text or default) if node is not None else default

    hdr = find(root, "s:SyncHdr")
    session_id = findtext(hdr, "s:SessionID")
    msg_id     = findtext(hdr, "s:MsgID")
    device_id  = findtext(hdr, "s:Source/s:LocURI")

    commands = []
    body_el = find(root, "s:SyncBody")
    if body_el is not None:
        for child in body_el:
            tag = etree.QName(child.tag).localname
            if tag in ("Add", "Replace", "Get", "Delete", "Exec"):
                cmd_id = findtext(child, "s:CmdID")
                for item in child.findall("s:Item", namespaces=ns):
                    uri         = findtext(item, "s:Target/s:LocURI")
                    data        = findtext(item, "s:Data")
                    meta_format = findtext(item, "s:Meta/s:Format")
                    commands.append(SyncMLCommand(
                        cmd_type=tag, cmd_id=cmd_id,
                        uri=uri, data=data, meta_format=meta_format,
                    ))
            elif tag == "Alert":
                cmd_id     = findtext(child, "s:CmdID")
                alert_code = findtext(child, "s:Data")
                commands.append(SyncMLCommand(
                    cmd_type="Alert", cmd_id=cmd_id, alert_code=alert_code,
                ))

    return SyncMLSession(
        session_id=session_id,
        msg_id=msg_id,
        device_id=device_id,
        commands=commands,
    )


# ------------------------------------------------------------------
# Builder
# ------------------------------------------------------------------

class SyncMLResponse:
    """
    Fluent builder for OMA-DM SyncML server responses.

    Usage:
        xml = (
            SyncMLResponse(session_id="1", msg_id="2", device_uri="./DeviceInfo")
            .add_status(cmd_ref="0", cmd="SyncHdr", status_code=STATUS_OK)
            .replace(uri="./Device/Vendor/MSFT/Policy/Config/Update/AllowAutoUpdate",
                     data="0", fmt="int")
            .build()
        )
    """

    def __init__(self, session_id: str, msg_id: str, server_uri: str, device_uri: str):
        self._session_id = session_id
        self._msg_id     = msg_id
        self._server_uri = server_uri
        self._device_uri = device_uri
        self._cmd_id     = 1
        self._body_cmds  = []  # list of lxml elements

    def _next_id(self) -> str:
        cid = str(self._cmd_id)
        self._cmd_id += 1
        return cid

    # -- Status ----------------------------------------------------------

    def add_status(self, cmd_ref: str, cmd: str, status_code: str = STATUS_OK) -> "SyncMLResponse":
        el = etree.Element("Status")
        etree.SubElement(el, "CmdID").text   = self._next_id()
        etree.SubElement(el, "MsgRef").text   = self._msg_id
        etree.SubElement(el, "CmdRef").text   = cmd_ref
        etree.SubElement(el, "Cmd").text      = cmd
        etree.SubElement(el, "Data").text     = status_code
        self._body_cmds.append(el)
        return self

    # -- Management commands ---------------------------------------------

    def replace(self, uri: str, data: str, fmt: str = "chr") -> "SyncMLResponse":
        """Send a Replace command — most common CSP policy push."""
        return self._mgmt_cmd("Replace", uri, data, fmt)

    def add(self, uri: str, data: str, fmt: str = "chr") -> "SyncMLResponse":
        return self._mgmt_cmd("Add", uri, data, fmt)

    def get(self, uri: str) -> "SyncMLResponse":
        el = etree.Element("Get")
        etree.SubElement(el, "CmdID").text = self._next_id()
        item = etree.SubElement(el, "Item")
        target = etree.SubElement(item, "Target")
        etree.SubElement(target, "LocURI").text = uri
        self._body_cmds.append(el)
        return self

    def delete(self, uri: str) -> "SyncMLResponse":
        el = etree.Element("Delete")
        etree.SubElement(el, "CmdID").text = self._next_id()
        item = etree.SubElement(el, "Item")
        target = etree.SubElement(item, "Target")
        etree.SubElement(target, "LocURI").text = uri
        self._body_cmds.append(el)
        return self

    def _mgmt_cmd(self, cmd_type: str, uri: str, data: str, fmt: str) -> "SyncMLResponse":
        el = etree.Element(cmd_type)
        etree.SubElement(el, "CmdID").text = self._next_id()
        item = etree.SubElement(el, "Item")
        target = etree.SubElement(item, "Target")
        etree.SubElement(target, "LocURI").text = uri
        meta = etree.SubElement(item, "Meta")
        etree.SubElement(meta, "Format").text = fmt
        etree.SubElement(meta, "Type").text   = "text/plain"
        etree.SubElement(item, "Data").text   = data
        self._body_cmds.append(el)
        return self

    # -- Build -----------------------------------------------------------

    def build(self) -> bytes:
        """Serialize to a UTF-8 encoded SyncML XML document."""
        root = etree.Element("SyncML", nsmap=NSMAP)

        # Header
        hdr = etree.SubElement(root, "SyncHdr")
        etree.SubElement(hdr, "VerDTD").text    = "1.2"
        etree.SubElement(hdr, "VerProto").text  = "DM/1.2"
        etree.SubElement(hdr, "SessionID").text = self._session_id
        etree.SubElement(hdr, "MsgID").text     = self._msg_id
        tgt = etree.SubElement(hdr, "Target")
        etree.SubElement(tgt, "LocURI").text    = self._device_uri
        src = etree.SubElement(hdr, "Source")
        etree.SubElement(src, "LocURI").text    = self._server_uri

        # Body
        body = etree.SubElement(root, "SyncBody")
        for cmd in self._body_cmds:
            body.append(cmd)
        etree.SubElement(body, "Final")

        return etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)


@dataclass
class SyncMLStatus:
    """
    Parsed representation of a Status block sent by the device.
    Windows sends one Status per command the server issued in the previous session.

    cmd_ref:     CmdID of the server command this status refers to
    cmd:         Command type that was acknowledged (Replace, Add, Get, etc.)
    status_code: OMA-DM status code — "200" = OK, "500" = error, etc.
    """
    cmd_ref: str
    cmd: str
    status_code: str


def parse_status_blocks(body: bytes) -> list[SyncMLStatus]:
    """
    Extract all Status blocks from a device SyncML message.

    Windows sends Status blocks in the session following the one where
    the server issued commands. Parse these to know whether each CSP
    policy command was accepted or rejected by the device.
    """
    root = etree.fromstring(body)
    ns = {"s": NS}
    statuses = []

    body_el = root.find("s:SyncBody", namespaces=ns)
    if body_el is None:
        return statuses

    for child in body_el:
        tag = etree.QName(child.tag).localname
        if tag == "Status":
            cmd_ref     = child.findtext("s:CmdRef",  namespaces=ns) or ""
            cmd         = child.findtext("s:Cmd",     namespaces=ns) or ""
            status_code = child.findtext("s:Data",    namespaces=ns) or ""
            # Skip the SyncHdr acknowledgment (CmdRef=0) — that's session-level,
            # not command-level. We only care about CSP command statuses.
            if cmd_ref != "0":
                statuses.append(SyncMLStatus(
                    cmd_ref=cmd_ref,
                    cmd=cmd,
                    status_code=status_code,
                ))

    return statuses
