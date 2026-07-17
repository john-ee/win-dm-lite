"""
core/wstrust.py — WS-Trust / MS-MDE2 SOAP helpers

The enrollment endpoint speaks WS-Trust 2005 wrapped in SOAP 1.2.
This module parses incoming enrollment requests and builds the
WSTEP (WS-Trust X.509v3 Token Enrollment Protocol) response
that Windows expects.

Key SOAP namespaces used by Windows enrollment:
  s:   http://www.w3.org/2003/05/soap-envelope
  a:   http://www.w3.org/2005/08/addressing
  u:   http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd
  wst: http://docs.oasis-open.org/ws-sx/ws-trust/200512
  wsse: http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd
"""

import base64
import logging
import uuid
from lxml import etree

logger = logging.getLogger(__name__)

# Namespace map
NS = {
    "s":    "http://www.w3.org/2003/05/soap-envelope",
    "a":    "http://www.w3.org/2005/08/addressing",
    "u":    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
    "wst":  "http://docs.oasis-open.org/ws-sx/ws-trust/200512",
    "wsse": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
    "ac":   "http://schemas.xmlsoap.org/ws/2006/12/authorization",
    "xcep": "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy",
    "ms":   "http://schemas.microsoft.com/windows/pki/2009/01/enrollment",
}


def _findtext(root, xpath: str, default: str = "") -> str:
    node = root.find(xpath, namespaces=NS)
    return (node.text or default) if node is not None else default


# ------------------------------------------------------------------
# Discovery
# ------------------------------------------------------------------

def parse_discovery_request(body: bytes) -> dict:
    """Extract email/UPN from the Discovery SOAP request."""
    root = etree.fromstring(body)
    email = _findtext(root, ".//ms:EmailAddress")
    return {"email": email}


def build_discovery_response(discovery_url: str, policy_url: str, enrollment_url: str) -> bytes:
    """
    Return the Discovery SOAP response telling the device where
    the Policy and Enrollment endpoints are.
    """
    resp_id = f"urn:uuid:{uuid.uuid4()}"
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action s:mustUnderstand="1">
      http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse
    </a:Action>
    <a:RelatesTo>{resp_id}</a:RelatesTo>
  </s:Header>
  <s:Body>
    <DiscoverResponse xmlns="http://schemas.microsoft.com/windows/management/2012/01/enrollment">
      <DiscoverResult>
        <AuthPolicy>OnPremise</AuthPolicy>
        <EnrollmentVersion>3.0</EnrollmentVersion>
        <EnrollmentPolicyServiceUrl>{policy_url}</EnrollmentPolicyServiceUrl>
        <EnrollmentServiceUrl>{enrollment_url}</EnrollmentServiceUrl>
      </DiscoverResult>
    </DiscoverResponse>
  </s:Body>
</s:Envelope>"""
    return xml.strip().encode("utf-8")


# ------------------------------------------------------------------
# Policy
# ------------------------------------------------------------------

def build_policy_response() -> bytes:
    """
    Return the certificate policy SOAP response.
    Tells Windows what key size and algorithm to use for the CSR it will generate.
    """
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing"
            xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <s:Header>
    <a:Action s:mustUnderstand="1">
      http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse
    </a:Action>
  </s:Header>
  <s:Body xmlns:xcep="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">
    <xcep:GetPoliciesResponse>
      <xcep:response>
        <xcep:policies>
          <xcep:policy>
            <xcep:policyOIDReference>0</xcep:policyOIDReference>
            <xcep:cAs/>
            <xcep:attributes>
              <xcep:commonName>MDMEnrollment</xcep:commonName>
              <xcep:policySchema>3</xcep:policySchema>
              <xcep:certificateValidity>
                <xcep:validityPeriodSeconds>31536000</xcep:validityPeriodSeconds>
                <xcep:renewalPeriodSeconds>2592000</xcep:renewalPeriodSeconds>
              </xcep:certificateValidity>
              <xcep:permission>
                <xcep:enroll>true</xcep:enroll>
                <xcep:autoEnroll>false</xcep:autoEnroll>
              </xcep:permission>
              <xcep:privateKeyAttributes>
                <xcep:minimalKeyLength>2048</xcep:minimalKeyLength>
                <xcep:keySpec>2</xcep:keySpec>
                <xcep:keyUsageProperty>32</xcep:keyUsageProperty>
                <xcep:permissions/>
                <xcep:algorithmOIDReference>0</xcep:algorithmOIDReference>
                <xcep:cryptoProviders/>
              </xcep:privateKeyAttributes>
              <xcep:revision>
                <xcep:majorRevision>101</xcep:majorRevision>
                <xcep:minorRevision>0</xcep:minorRevision>
              </xcep:revision>
              <xcep:supersededPolicies/>
              <xcep:privateKeyFlags>0</xcep:privateKeyFlags>
              <xcep:subjectNameFlags>0</xcep:subjectNameFlags>
              <xcep:enrollmentFlags>0</xcep:enrollmentFlags>
              <xcep:generalFlags>0</xcep:generalFlags>
              <xcep:hashAlgorithmOIDReference>0</xcep:hashAlgorithmOIDReference>
              <xcep:rARequirements/>
              <xcep:keyArchivalAttributes/>
              <xcep:extensions/>
            </xcep:attributes>
          </xcep:policy>
        </xcep:policies>
      </xcep:response>
      <xcep:cAs/>
      <xcep:oIDs>
        <xcep:oID>
          <xcep:value>1.2.840.113549.1.9.14</xcep:value>
          <xcep:group>1</xcep:group>
          <xcep:index>0</xcep:index>
          <xcep:defaultName>szOID_PKIX_KP_CLIENT_AUTH</xcep:defaultName>
        </xcep:oID>
        <xcep:oID>
          <xcep:value>1.2.840.113549.1.1.11</xcep:value>
          <xcep:group>2</xcep:group>
          <xcep:index>0</xcep:index>
          <xcep:defaultName>szOID_RSA_SHA256RSA</xcep:defaultName>
        </xcep:oID>
      </xcep:oIDs>
    </xcep:GetPoliciesResponse>
  </s:Body>
</s:Envelope>"""
    return xml.strip().encode("utf-8")


# ------------------------------------------------------------------
# Enrollment
# ------------------------------------------------------------------

def parse_enrollment_request(body: bytes) -> dict:
    """
    Extract the BinarySecurityToken (base64 CSR) and device metadata
    from the WS-Trust enrollment SOAP request.
    """
    root = etree.fromstring(body)

    # CSR is a base64-encoded PKCS#10 in a BinarySecurityToken
    token_node = root.find(".//wsse:BinarySecurityToken", namespaces=NS)
    csr_b64 = token_node.text.strip() if token_node is not None else ""

    # UPN or device ID from security header
    username = _findtext(root, ".//wsse:Username")

    # Additional context Windows sends
    device_type = _findtext(root, ".//ac:ContextItem[@Name='DeviceType']/ac:Value")
    os_edition  = _findtext(root, ".//ac:ContextItem[@Name='OSEdition']/ac:Value")
    device_name = _findtext(root, ".//ac:ContextItem[@Name='DeviceName']/ac:Value")

    # Hardware device ID — stable across re-enrollments.
    # Windows sends this as HWDevID in the enrollment context.
    # Used as the primary device identifier so that re-enrolling the same
    # machine updates the existing record rather than creating a duplicate.
    hw_dev_id = _findtext(root, ".//ac:ContextItem[@Name='HWDevID']/ac:Value")

    return {
        "csr_b64":     csr_b64,
        "username":    username,
        "device_type": device_type,
        "os_edition":  os_edition,
        "device_name": device_name,
        "hw_dev_id":   hw_dev_id,
    }


def build_enrollment_response(
    signed_cert_pem: bytes,
    ca_cert_b64: str,
    management_url: str,
) -> bytes:
    """
    Build the WS-Trust RSTR (RequestSecurityTokenResponse) containing:
      - The signed device certificate (DER base64)
      - The CA certificate (for chain validation)
      - The management server URL for future OMA-DM sessions
    """
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend

    cert_obj = cx509.load_pem_x509_certificate(signed_cert_pem, default_backend())
    cert_der_b64 = base64.b64encode(
        cert_obj.public_bytes(serialization.Encoding.DER)
    ).decode()

    provisioning_xml = f"""<wap-provisioningdoc version="1.1">
  <characteristic type="CertificateStore">
    <characteristic type="Root">
      <characteristic type="System">
        <characteristic type="MDMRootCA">
          <parm name="EncodedCertificate" value="{ca_cert_b64}"/>
        </characteristic>
      </characteristic>
    </characteristic>
    <characteristic type="My">
      <characteristic type="User">
        <characteristic type="MDMDeviceCert">
          <parm name="EncodedCertificate" value="{cert_der_b64}"/>
        </characteristic>
      </characteristic>
    </characteristic>
  </characteristic>
  <characteristic type="w7 APPLICATION">
    <parm name="PROVIDER-ID" value="MDMServer"/>
    <parm name="SERVER" value="{management_url}"/>
    <parm name="SSLCLIENTCERTSEARCHCRITERIA"
          value="Subject=MDMDeviceCert&amp;Stores=My%5CUser"/>
    <characteristic type="APPAUTH">
      <parm name="AUTHTYPE" value="CLIENT"/>
    </characteristic>
  </characteristic>
</wap-provisioningdoc>"""

    provisioning_b64 = base64.b64encode(provisioning_xml.encode("utf-8")).decode()

    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing"
            xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <s:Header>
    <a:Action s:mustUnderstand="1">
      http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep
    </a:Action>
  </s:Header>
  <s:Body>
    <RequestSecurityTokenResponseCollection
        xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <RequestSecurityTokenResponse>
        <TokenType>
          http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken
        </TokenType>
        <RequestedSecurityToken>
          <BinarySecurityToken
              xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
              ValueType="http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentProvisionDoc"
              EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">
            {provisioning_b64}
          </BinarySecurityToken>
        </RequestedSecurityToken>
        <RequestID>0</RequestID>
      </RequestSecurityTokenResponse>
    </RequestSecurityTokenResponseCollection>
  </s:Body>
</s:Envelope>"""
    return xml.strip().encode("utf-8")
