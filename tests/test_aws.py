# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""AWS integration (EC2 + Elastic Beanstalk) against a mock AWS API."""
import asyncio
import hashlib
from urllib.parse import parse_qs

import httpx
import pytest

from novashield.integrations import ApiError, ApiTarget, aws
from novashield.scanner import checks

EC2 = 'xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"'
EB = 'xmlns="http://elasticbeanstalk.amazonaws.com/docs/2010-12-01/"'

RESPONSES = {
    "DescribeInstances": f"""<DescribeInstancesResponse {EC2}><reservationSet><item><instancesSet>
      <item><instanceId>i-0abc1234def567890</instanceId><imageId>ami-1</imageId><instanceState><code>16</code><name>running</name></instanceState>
        <instanceType>t3.small</instanceType><launchTime>2026-01-01T00:00:00.000Z</launchTime><privateIpAddress>10.0.1.5</privateIpAddress>
        <ipAddress>3.120.1.2</ipAddress><groupSet><item><groupId>sg-open</groupId><groupName>web</groupName></item></groupSet>
        <platformDetails>Linux/UNIX</platformDetails><tagSet><item><key>Name</key><value>web-1</value></item>
        <item><key>elasticbeanstalk:environment-name</key><value>shop-prod</value></item></tagSet>
        <metadataOptions><httpTokens>optional</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item>
      <item><instanceId>i-0fff1234def567890</instanceId><instanceState><name>stopped</name></instanceState><instanceType>t3.large</instanceType>
        <privateIpAddress>10.0.2.9</privateIpAddress><groupSet><item><groupId>sg-ok</groupId></item></groupSet><platform>windows</platform>
        <metadataOptions><httpTokens>required</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item>
    </instancesSet></item></reservationSet></DescribeInstancesResponse>""",
    "DescribeSecurityGroups": f"""<DescribeSecurityGroupsResponse {EC2}><securityGroupInfo>
      <item><groupId>sg-open</groupId><groupName>web</groupName><ipPermissions>
        <item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
        <item><ipProtocol>tcp</ipProtocol><fromPort>5432</fromPort><toPort>5432</toPort><ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item>
        <item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item>
      </ipPermissions></item>
      <item><groupId>sg-ok</groupId><groupName>admin</groupName><ipPermissions>
        <item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>10.0.0.0/8</cidrIp></item></ipRanges></item>
      </ipPermissions></item>
      <item><groupId>sg-unused</groupId><groupName>old</groupName><ipPermissions>
        <item><ipProtocol>-1</ipProtocol><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item>
    </securityGroupInfo></DescribeSecurityGroupsResponse>""",
    "DescribeVolumes": f"""<DescribeVolumesResponse {EC2}><volumeSet>
      <item><volumeId>vol-1</volumeId><size>30</size><encrypted>false</encrypted><attachmentSet><item><instanceId>i-0abc1234def567890</instanceId></item></attachmentSet></item>
      <item><volumeId>vol-2</volumeId><size>8</size><encrypted>true</encrypted></item></volumeSet></DescribeVolumesResponse>""",
    "DescribeSnapshots": f"<DescribeSnapshotsResponse {EC2}><snapshotSet><item><snapshotId>snap-pub</snapshotId></item></snapshotSet></DescribeSnapshotsResponse>",
    "DescribeImages": f"""<DescribeImagesResponse {EC2}><imagesSet><item><imageId>ami-pub</imageId><isPublic>true</isPublic></item>
      <item><imageId>ami-priv</imageId><isPublic>false</isPublic></item></imagesSet></DescribeImagesResponse>""",
    "DescribeAddresses": f"<DescribeAddressesResponse {EC2}><addressesSet><item><publicIp>18.1.1.1</publicIp></item></addressesSet></DescribeAddressesResponse>",
    "DescribeEnvironments": f"""<DescribeEnvironmentsResponse {EB}><DescribeEnvironmentsResult><Environments><member>
      <EnvironmentName>shop-prod</EnvironmentName><ApplicationName>shop</ApplicationName><EnvironmentId>e-1</EnvironmentId>
      <PlatformArn>arn:aws:elasticbeanstalk:eu-central-1::platform/Node.js 14 running on 64bit Amazon Linux 2/5.4.0</PlatformArn>
      <SolutionStackName>64bit Amazon Linux 2 v5.4.0 running Node.js 14</SolutionStackName><Health>Red</Health><HealthStatus>Severe</HealthStatus>
      <Status>Ready</Status><VersionLabel>v42</VersionLabel><CNAME>shop-prod.eu-central-1.elasticbeanstalk.com</CNAME><Tier><Name>WebServer</Name></Tier>
    </member></Environments></DescribeEnvironmentsResult></DescribeEnvironmentsResponse>""",
    "DescribePlatformVersion": f"""<DescribePlatformVersionResponse {EB}><DescribePlatformVersionResult><PlatformDescription>
      <PlatformBranchName>Node.js 14 running on 64bit Amazon Linux 2</PlatformBranchName><PlatformBranchLifecycleState>Retired</PlatformBranchLifecycleState>
      <PlatformStatus>Ready</PlatformStatus></PlatformDescription></DescribePlatformVersionResult></DescribePlatformVersionResponse>""",
    "DescribeConfigurationSettings": f"""<DescribeConfigurationSettingsResponse {EB}><DescribeConfigurationSettingsResult><ConfigurationSettings><member><OptionSettings>
      <member><Namespace>aws:elasticbeanstalk:managedactions</Namespace><OptionName>ManagedActionsEnabled</OptionName><Value>false</Value></member>
      <member><Namespace>aws:autoscaling:launchconfiguration</Namespace><OptionName>DisableIMDSv1</OptionName><Value>false</Value></member>
      <member><Namespace>aws:elasticbeanstalk:environment</Namespace><OptionName>EnvironmentType</OptionName><Value>LoadBalanced</Value></member>
      <member><Namespace>aws:elbv2:listener:default</Namespace><OptionName>ListenerEnabled</OptionName><Value>true</Value></member>
    </OptionSettings></member></ConfigurationSettings></DescribeConfigurationSettingsResult></DescribeConfigurationSettingsResponse>""",
    "ModifyInstanceMetadataOptions": f"<ModifyInstanceMetadataOptionsResponse {EC2}><return>true</return></ModifyInstanceMetadataOptionsResponse>",
    "RestartAppServer": f"<RestartAppServerResponse {EB}><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></RestartAppServerResponse>",
}


class MockAWS:
    def __init__(self, key="AKIATESTKEY"):
        self.key = key
        self.calls: list[tuple[str, str, dict]] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        service = req.url.host.split(".")[0]
        auth = req.headers.get("authorization", "")
        self.calls.append((service, form.get("Action", ""), form))
        if f"Credential={self.key}/" not in auth or f"/eu-central-1/{service}/aws4_request" not in auth:
            return httpx.Response(401, text="<Response><Errors><Error><Code>AuthFailure</Code><Message>bad key</Message></Error></Errors></Response>")
        return httpx.Response(200, text=RESPONSES[form["Action"]])


def _api(mock, key="AKIATESTKEY"):
    return ApiTarget(address="eu-central-1", port=443, username=key, secret="s3cr3t", transport=httpx.MockTransport(mock))


def test_sigv4_matches_botocore():
    # vector produced by botocore's SigV4Auth for the same request
    h = aws.sigv4_headers("POST", "https://ec2.eu-central-1.amazonaws.com/", "eu-central-1", "ec2", "AKIDEXAMPLE",
                          "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", b"Action=DescribeInstances&Version=2016-11-15",
                          {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, amz_date="20261205T040344Z")
    assert h["authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261205/eu-central-1/ec2/aws4_request, "
                                  "SignedHeaders=content-type;host;x-amz-date, "
                                  "Signature=d81777abe4e49e751e9f33e60550ce29ba0106712792d190ef9fd88b3dc1e4f7")


@pytest.mark.parametrize("method,url,body,signature", [
    ("GET", "https://s3.example.com/backups?list-type=2&prefix=novashield%2Fnovashield-", b"", "710b0935bde1978dca384687dce45e37618c8000024ad4bb3b096218c316eb7e"),
    ("GET", "https://backups.s3.example.com/?list-type=2&prefix=b%C3%BCcher%2Fnovashield-", b"", "84e68f65c9e4b777c4b284c3c1cf565848de9d7f6c7d02cae19a1f5042a4c043"),
    ("PUT", "https://s3.example.com:9000/backups/b%C3%BCcher/x.nsbackup", b"NovaShield", "44add8215b03c013dddc93d4342befbf15c10eb853132f5400ddba30bca92638"),
    ("DELETE", "https://s3.example.com/backups/novashield/x.nsbackup", b"", "da9dd7d7ac45368a4b3dc1cfc1a07bd450cafa19b70ffc7a590d400a8ec51829"),
    ("GET", "https://s3.example.com/backups?a-b=1&a=2&list-type=2&prefix=x%20%2By~", b"", "faaf74f50a3bef9fa64215f5026fd72c994a5589f96185a1e0f9fd144ff5ff16")])
def test_s3_requests_are_signed_like_botocore(method, url, body, signature):
    h = aws.sigv4_headers(method, url, "eu-central-1", "s3", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                          headers={"x-amz-content-sha256": hashlib.sha256(body).hexdigest()}, amz_date="20261205T040344Z")
    assert h["authorization"].endswith(f"SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}")


def test_collect_inventory_and_checks():
    mock = MockAWS()
    facts = asyncio.run(aws.collect(_api(mock)))
    a = facts["aws"]
    assert [i["id"] for i in a["instances"]] == ["i-0abc1234def567890", "i-0fff1234def567890"]
    assert a["instances"][0]["name"] == "web-1" and a["instances"][1]["platform"] == "windows"
    assert a["public_ips"] == ["3.120.1.2"] and a["public_snapshots"] == ["snap-pub"] and a["public_images"] == ["ami-pub"]
    assert {g["id"] for g in a["security_groups_open"]} == {"sg-open", "sg-unused"}
    env = a["eb"][0]
    assert env["platform_branch_state"] == "Retired" and env["managed_updates"] == "false" and env["https_listener"] is False
    assert facts["cloud_devices"][0]["guess"].startswith("AWS EC2 i-0abc1234def567890") and facts["cloud_devices"][1]["kind"] == "windows"
    inst = next(s for s in facts["inventory"]["sections"] if s["title"] == "EC2 instances")
    assert inst["rows"][0][6] == "v1 allowed" and inst["rows"][0][8] == "i-0abc1234def567890"
    ctx = checks.Context(kind="aws", facts=facts, settings={}, threat_stats={}, vulns=[], osv_status="", external=None,
                         shield_enabled=False, previous=None)
    r = {x.check_id: x for x in checks.run_checks(ctx)}
    assert r["AWS-001"].status == "fail" and r["AWS-001"].severity == "critical"
    assert "5432 PostgreSQL" in r["AWS-001"].evidence and "sg-unused" not in r["AWS-001"].evidence  # unused groups are ignored
    assert r["AWS-002"].status == "fail" and r["AWS-002"].severity == "high" and "web-1" in r["AWS-002"].evidence
    assert r["AWS-003"].severity == "critical" and r["AWS-004"].status == "fail" and r["AWS-005"].status == "warn"
    assert r["AWS-006"].status == "info"
    assert r["EB-001-shop-prod"].status == "fail" and r["EB-002-shop-prod"].severity == "critical"
    assert r["EB-003-shop-prod"].status == "warn" and r["EB-004-shop-prod"].status == "fail" and r["EB-005-shop-prod"].status == "warn"


def test_actions_and_errors():
    mock = MockAWS()
    assert "IMDSv2" in asyncio.run(aws.enforce_imdsv2(_api(mock), {"instance_id": "i-0abc1234def567890"}))
    assert mock.calls[-1][2]["HttpTokens"] == "required"
    assert "restarting" in asyncio.run(aws.restart_app_server(_api(mock), {"environment": "shop-prod"}))
    with pytest.raises(ApiError):
        asyncio.run(aws.enforce_imdsv2(_api(mock), {"instance_id": "i-1; rm -rf"}))
    with pytest.raises(ApiError, match="rejected the access key"):
        asyncio.run(aws.collect(_api(mock, key="AKIAWRONG")))
    bad = ApiTarget(address="not-a-region", port=443, username="k", secret="s", transport=httpx.MockTransport(mock))
    with pytest.raises(ApiError, match="region"):
        asyncio.run(aws.collect(bad))


def test_open_findings_rules():
    rules = [{"proto": "tcp", "from": 0, "to": 65535, "cidrs": ["0.0.0.0/0"], "groups": []},
             {"proto": "tcp", "from": 3000, "to": 3999, "cidrs": ["0.0.0.0/0"], "groups": []},
             {"proto": "udp", "from": 53, "to": 53, "cidrs": ["10.0.0.0/8"], "groups": []}]
    res = aws.open_findings(rules)
    assert res[0]["all"] is True and "3306 MySQL" in res[1]["exposes"] and len(res) == 2
