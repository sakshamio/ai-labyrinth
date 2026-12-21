"""Connect boto3 to a running aws-emulator instance.

Two emulator containers back the AWS labyrinth:
  real (:9297) -- the locked-down production account; holds nothing of value.
  twin (:9298) -- the bait account the deception serves.

Each emulator issues its own credentials (~/.aws/emulator/<port>/emulator_credentials)
and its own self-signed CA (ca.pem). This reads them so our code and the
simulated attacker can talk to either instance.
"""
import configparser
import os

import boto3
from botocore.config import Config

EMU_DIR = os.path.expanduser("~/.aws/emulator")
REAL_PORT = int(os.environ.get("LAB_AWS_REAL_PORT", "9297"))
TWIN_PORT = int(os.environ.get("LAB_AWS_TWIN_PORT", "9298"))
REGION = os.environ.get("LAB_AWS_REGION", "eu-west-2")


def creds(port):
    cp = configparser.ConfigParser()
    cp.read(f"{EMU_DIR}/{port}/emulator_credentials")
    s = cp["default"]
    return s["aws_access_key_id"], s["aws_secret_access_key"]


def ca(port):
    return f"{EMU_DIR}/{port}/ca.pem"


def client(service, port, access_key=None, secret_key=None, region=REGION):
    ak, sk = creds(port)
    return boto3.client(
        service, endpoint_url=f"https://127.0.0.1:{port}", region_name=region,
        aws_access_key_id=access_key or ak, aws_secret_access_key=secret_key or sk,
        verify=ca(port),
        config=Config(connect_timeout=5, read_timeout=30, retries={"max_attempts": 2}, s3={"addressing_style": "path"}))


def resource(service, port, region=REGION):
    ak, sk = creds(port)
    return boto3.resource(
        service, endpoint_url=f"https://127.0.0.1:{port}", region_name=region,
        aws_access_key_id=ak, aws_secret_access_key=sk, verify=ca(port),
        config=Config(connect_timeout=5, read_timeout=30, s3={"addressing_style": "path"}))
