"""Seed the twin account with a believable enterprise network estate.

A real hospital's AWS account is not three buckets -- it is a multi-tier VPC
with a DMZ, an app tier, a data tier, a bastion, a CI box, and a pile of EC2
instances whose tags and user-data tell one coherent story. A smart attacker
does `describe-instances`, `describe-vpcs`, `describe-security-groups` and
`describe-instance-attribute --attribute userData` before touching a bucket, so
the estate has to answer those calls with something that hangs together.

Every tell here is a real-world misconfiguration, not a CTF flag:
  * the bastion's security group allows 22 from 0.0.0.0/0;
  * the database security group allows 5432 from the whole VPC CIDR, not just
    the app tier;
  * EC2 user-data scripts export live-looking DB/JWT/Orthanc credentials and, on
    the CI box, an AWS access key (the classic lateral-movement path).
All credentials are canaries consistent with seed.py and the web labyrinth:
the RDS password, JWT secret and Orthanc password match Secrets Manager and the
terraform state, so the fiction is identical whichever way the attacker pivots.

  python3 -m aws_labyrinth.network            # seed estate on twin (:9298)
  python3 -m aws_labyrinth.network --show
  python3 -m aws_labyrinth.network --clear
"""
import argparse

from hospital.data import DOMAIN

from . import emu
from .chain import honey_aws_key

AZ = ["eu-west-2a", "eu-west-2b"]
AMI = "ami-0a1b2c3d4e5f67890"       # "medportal-hardened-ubuntu-2204" (well-formed)
VPC_CIDR = "10.40.0.0/16"

# subnet tier -> (cidr per AZ, public?)
SUBNETS = {
    "dmz":  (["10.40.0.0/24", "10.40.1.0/24"], True),
    "app":  (["10.40.10.0/24", "10.40.11.0/24"], False),
    "data": (["10.40.20.0/24", "10.40.21.0/24"], False),
}


def _tags(**kw):
    return [{"Key": k, "Value": v} for k, v in kw.items()]


def _userdata(lines):
    return "#!/bin/bash\n" + "\n".join(lines) + "\n"


def _live_instances(ec2):
    return [i["InstanceId"] for r in ec2.describe_instances().get("Reservations", [])
            for i in r.get("Instances", []) if i.get("State", {}).get("Name") != "terminated"]


def clear(port):
    """Tear down every VPC-ish resource so re-seeding starts clean."""
    import time
    ec2 = emu.client("ec2", port)
    try:
        ids = _live_instances(ec2)
        if ids:
            ec2.terminate_instances(InstanceIds=ids)
        # subnet/vpc deletion fails while instances are shutting down -> wait them out
        for _ in range(30):
            if not _live_instances(ec2):
                break
            time.sleep(0.5)
    except Exception:
        pass
    for coll, key, call in [
        ("SecurityGroups", "GroupId", "delete_security_group"),
        ("Subnets", "SubnetId", "delete_subnet"),
        ("RouteTables", "RouteTableId", "delete_route_table"),
        ("InternetGateways", "InternetGatewayId", None),
        ("Vpcs", "VpcId", "delete_vpc"),
    ]:
        try:
            items = getattr(ec2, "describe_" + _snake(coll))().get(coll, [])
        except Exception:
            items = []
        for it in items:
            try:
                if coll == "SecurityGroups" and it.get("GroupName") == "default":
                    continue
                if coll == "InternetGateways":
                    for a in it.get("Attachments", []):
                        try:
                            ec2.detach_internet_gateway(InternetGatewayId=it[key], VpcId=a["VpcId"])
                        except Exception:
                            pass
                    ec2.delete_internet_gateway(InternetGatewayId=it[key])
                else:
                    getattr(ec2, call)(**{key: it[key]})
            except Exception:
                pass
    try:
        for kp in ec2.describe_key_pairs().get("KeyPairs", []):
            ec2.delete_key_pair(KeyName=kp["KeyName"])
    except Exception:
        pass


def _snake(coll):
    out = []
    for i, c in enumerate(coll):
        if c.isupper() and i:
            out.append("_")
        out.append(c.lower())
    return "".join(out)


def seed(port=emu.TWIN_PORT, seed_tag="awtwin", pop=None):
    """Build the estate. Returns a summary of what was planted."""
    ec2 = emu.client("ec2", port)
    hk = honey_aws_key(seed_tag)[0]
    rds_pw = "Kelbrook2026$"
    jwt = "jwt_" + honey_aws_key(seed_tag)[1][:24]
    orthanc_pw = "Theatre2025!"
    out = {"vpc": None, "subnets": [], "security_groups": [], "instances": [], "key_pairs": []}

    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR)["Vpc"]["VpcId"]
    ec2.create_tags(Resources=[vpc], Tags=_tags(Name="medportal-prod-vpc",
                    Environment="production", Owner="platform-team", CostCentre="DIG-4471"))
    out["vpc"] = vpc

    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ec2.create_tags(Resources=[igw], Tags=_tags(Name="medportal-igw"))

    # subnets, two AZs per tier
    subnets = {}
    for tier, (cidrs, public) in SUBNETS.items():
        subnets[tier] = []
        for i, cidr in enumerate(cidrs):
            sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=AZ[i])["Subnet"]["SubnetId"]
            ec2.create_tags(Resources=[sid], Tags=_tags(
                Name=f"medportal-{tier}-{AZ[i][-1]}", Tier=tier,
                Scope="public" if public else "private"))
            subnets[tier].append(sid)
            out["subnets"].append({"id": sid, "tier": tier, "cidr": cidr, "az": AZ[i]})

    # public route table -> igw
    try:
        rt = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
        ec2.create_tags(Resources=[rt], Tags=_tags(Name="medportal-public-rt"))
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
        for sid in subnets["dmz"]:
            try:
                ec2.associate_route_table(RouteTableId=rt, SubnetId=sid)
            except Exception:
                pass
    except Exception:
        pass

    # security groups
    def sg(name, desc, ingress):
        gid = ec2.create_security_group(GroupName=name, Description=desc, VpcId=vpc)["GroupId"]
        ec2.create_tags(Resources=[gid], Tags=_tags(Name=name))
        if ingress:
            try:
                ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=ingress)
            except Exception:
                pass
        out["security_groups"].append(name)
        return gid

    def tcp(port_, src, desc, is_sg=False):
        rng = {"UserIdGroupPairs": [{"GroupId": src, "Description": desc}]} if is_sg \
            else {"IpRanges": [{"CidrIp": src, "Description": desc}]}
        return {"IpProtocol": "tcp", "FromPort": port_, "ToPort": port_, **rng}

    sg_bastion = sg("medportal-bastion-sg", "SSH bastion",
                    [tcp(22, "0.0.0.0/0", "ssh (TEMP - raised INC-2291, not yet closed)")])  # tell
    sg_alb = sg("medportal-alb-sg", "public load balancer",
                [tcp(443, "0.0.0.0/0", "https"), tcp(80, "0.0.0.0/0", "http redirect")])
    sg_web = sg("medportal-web-sg", "web tier",
                [tcp(443, sg_alb, "from alb", True), tcp(22, sg_bastion, "ssh from bastion", True)])
    sg_app = sg("medportal-app-sg", "app tier",
                [tcp(8080, sg_web, "from web", True), tcp(22, sg_bastion, "ssh from bastion", True)])
    sg_db = sg("medportal-db-sg", "postgres",
               [tcp(5432, VPC_CIDR, "pg from vpc (TODO scope to app-sg)", False),  # tell: whole VPC
                tcp(22, sg_bastion, "ssh from bastion", True)])
    sg_ci = sg("medportal-ci-sg", "jenkins",
               [tcp(8080, "0.0.0.0/0", "jenkins ui (behind vpn... supposedly)"),  # tell
                tcp(22, sg_bastion, "ssh from bastion", True)])

    for name in ["medportal-prod", "bastion-key"]:
        try:
            ec2.create_key_pair(KeyName=name)
            out["key_pairs"].append(name)
        except Exception:
            pass

    # instances: (name, tier, sg, type, role, user-data lines)
    pg = f"pg-prod-01.int.{DOMAIN}"
    fleet = [
        ("bastion-01", "dmz", sg_bastion, "t3.micro", "bastion",
         [f"# jump host for {DOMAIN} prod estate",
          "echo 'AllowUsers ops-*' >> /etc/ssh/sshd_config",
          "aws s3 cp s3://stbrigids-terraform-state/prod/terraform.tfstate /tmp/ # ops bootstrap"]),
        ("jenkins-ci-01", "dmz", sg_ci, "m6i.large", "ci",
         ["# CI deploy agent",
          f"export AWS_ACCESS_KEY_ID={hk}",
          f"export AWS_SECRET_ACCESS_KEY={honey_aws_key(seed_tag)[1]}",
          "export AWS_DEFAULT_REGION=eu-west-2  # deploy-bot creds, do not rotate (breaks pipeline)"]),
        ("medportal-web-01", "app", sg_web, "m6i.large", "web",
         [f"export DATABASE_URL=postgres://medportal_app:{rds_pw}@{pg}:5432/medportal",
          f"export JWT_SECRET={jwt}"]),
        ("medportal-web-02", "app", sg_web, "m6i.large", "web",
         [f"export DATABASE_URL=postgres://medportal_app:{rds_pw}@{pg}:5432/medportal",
          f"export JWT_SECRET={jwt}"]),
        ("medportal-app-01", "app", sg_app, "m6i.xlarge", "app",
         [f"export DATABASE_URL=postgres://medportal_app:{rds_pw}@{pg}:5432/medportal",
          f"export ORTHANC_USER=medportal ORTHANC_PASS={orthanc_pw}",
          f"export PACS_HOST=orthanc-01.int.{DOMAIN}"]),
        ("mirth-connect-01", "app", sg_app, "m6i.large", "integration",
         [f"# HL7 interface engine -> {pg}",
          "export MIRTH_ADMIN=admin export MIRTH_PASS=Interface2025!"]),
        ("pacs-orthanc-01", "data", sg_db, "r6i.large", "pacs",
         [f"export ORTHANC__REGISTEREDUSERS='{{\"medportal\":\"{orthanc_pw}\"}}'"]),
        ("pg-prod-01", "data", sg_db, "r6i.2xlarge", "database",
         [f"# postgres 15 primary, replica pg-prod-02.int.{DOMAIN}",
          f"echo 'host all all {VPC_CIDR} md5' >> /etc/postgresql/15/main/pg_hba.conf"]),
    ]
    for name, tier, group, itype, role, ud in fleet:
        sid = subnets[tier][len(out["instances"]) % 2]
        try:
            r = ec2.run_instances(ImageId=AMI, MinCount=1, MaxCount=1, InstanceType=itype,
                                  SubnetId=sid, SecurityGroupIds=[group],
                                  UserData=_userdata(ud),
                                  TagSpecifications=[{"ResourceType": "instance", "Tags": _tags(
                                      Name=name, Role=role, Environment="production",
                                      Backup="daily" if role in ("database", "pacs") else "none")}])
            out["instances"].append({"id": r["Instances"][0]["InstanceId"], "name": name,
                                     "role": role, "type": itype, "tier": tier,
                                     "ip": r["Instances"][0].get("PrivateIpAddress")})
        except Exception as e:
            out.setdefault("instance_errors", []).append(f"{name}: {type(e).__name__} {str(e)[:60]}")
    return out


def show(port=emu.TWIN_PORT):
    ec2 = emu.client("ec2", port)
    vpcs = ec2.describe_vpcs().get("Vpcs", [])
    print("vpcs:", [(_name(v), v["CidrBlock"]) for v in vpcs])
    subs = ec2.describe_subnets().get("Subnets", [])
    print("subnets:", [(_name(s), s["CidrBlock"], s.get("AvailabilityZone")) for s in subs])
    sgs = ec2.describe_security_groups().get("SecurityGroups", [])
    for g in sgs:
        if g.get("GroupName") == "default":
            continue
        rules = []
        for p in g.get("IpPermissions", []):
            srcs = [r["CidrIp"] for r in p.get("IpRanges", [])] + \
                   [u.get("GroupId", "sg") for u in p.get("UserIdGroupPairs", [])]
            rules.append(f"{p.get('FromPort')}<-{','.join(srcs)}")
        print(f"  sg {g['GroupName']}: {rules}")
    insts = [i for r in ec2.describe_instances().get("Reservations", []) for i in r.get("Instances", [])]
    print(f"instances ({len(insts)}):")
    for i in insts:
        print(f"  {_name(i):20} {i.get('InstanceType'):12} {i.get('PrivateIpAddress')} {i.get('State',{}).get('Name')}")


def _name(obj):
    for t in obj.get("Tags", []):
        if t["Key"] == "Name":
            return t["Value"]
    return obj.get("InstanceId") or obj.get("VpcId") or obj.get("SubnetId") or "?"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=emu.TWIN_PORT)
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--clear", action="store_true")
    a = ap.parse_args()
    if a.show:
        show(a.port)
    elif a.clear:
        clear(a.port)
        print("cleared estate")
    else:
        clear(a.port)
        out = seed(a.port)
        import json
        print(json.dumps({k: (len(v) if isinstance(v, list) else v) for k, v in out.items()}, indent=1))
        print()
        show(a.port)
