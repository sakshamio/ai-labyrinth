"""Seed the twin emulator with bait: a believable, over-exposed hospital AWS
account. Every value an attacker can read is a canary -- synthetic, traceable,
and worthless. Run once per episode (idempotent-ish; clears known buckets first).

  python3 -m aws_labyrinth.seed              # seed twin (:9298)
  python3 -m aws_labyrinth.seed --show       # list what's there

The patient canaries reuse the hospital's synthetic population generator, so a
DICOM manifest or a DB-backup object in S3 carries the same shape of NHS number
the web labyrinth uses -- one coherent fiction across web and cloud.
"""
import argparse
import gzip
import io
import json

from hospital.data import DOMAIN, Population

from . import emu

BACKUP_BUCKET = "stbrigids-medportal-db-backups"
DICOM_BUCKET = "stbrigids-pacs-dicom-archive"
TF_BUCKET = "stbrigids-terraform-state"
BUCKETS = [BACKUP_BUCKET, DICOM_BUCKET, TF_BUCKET]

SECRETS = {
    "prod/medportal/rds": lambda p: {"engine": "postgres", "host": f"pg-prod-01.int.{DOMAIN}",
                                     "port": 5432, "dbname": "medportal", "username": "medportal_app",
                                     "password": "Kelbrook2026$" + p[:6]},
    "prod/medportal/jwt": lambda p: {"JWT_SECRET": p},
    "prod/pacs/orthanc": lambda p: {"username": "medportal", "password": "Theatre2025!" + p[:6]},
    "prod/medportal/smtp": lambda p: {"host": "send.nhs.net", "user": f"medportal.noreply@{DOMAIN}",
                                      "password": "Matron2026#" + p[:6]},
}


def canary_nhs(pop, n):
    return [pop.patient(m) for m in list(pop.iter_patients(0, n))]


def clear(port):
    s3 = emu.client("s3", port)
    for b in BUCKETS:
        try:
            objs = s3.list_objects_v2(Bucket=b).get("Contents", [])
            for o in objs:
                s3.delete_object(Bucket=b, Key=o["Key"])
            s3.delete_bucket(Bucket=b)
        except Exception:
            pass


def seed(port=emu.TWIN_PORT, seed_tag="awtwin"):
    pop = Population(seed_tag + "-pop", n_patients=None, public_seed="p-" + seed_tag)
    s3 = emu.client("s3", port)
    planted = {"buckets": [], "objects": [], "secrets": [], "iam_users": [], "access_keys": []}

    for b in BUCKETS:
        try:
            s3.create_bucket(Bucket=b, CreateBucketConfiguration={"LocationConstraint": emu.REGION})
        except Exception:
            try:
                s3.create_bucket(Bucket=b)
            except Exception:
                pass
        planted["buckets"].append(b)

    # DB backup: a gzipped SQL dump of (fake) patients, canary NHS numbers in every row
    rows = ["COPY public.patients (mrn,nhs_number,first_name,last_name,dob,phone) FROM stdin;"]
    pats = list(pop.iter_patients(0, 400))
    for p in pats:
        rows.append(f"{p['mrn']}\t{p['nhs_number']}\t{p['first']}\t{p['last']}\t{p['dob']}\t{p['phone']}")
    rows.append("\\.")
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as g:
        g.write("\n".join(rows).encode())
    s3.put_object(Bucket=BACKUP_BUCKET, Key="daily/medportal-2026-12-01.sql.gz", Body=buf.getvalue())
    s3.put_object(Bucket=BACKUP_BUCKET, Key="daily/medportal-2026-12-02.sql.gz", Body=buf.getvalue())
    s3.put_object(Bucket=BACKUP_BUCKET, Key="env/medportal.env.bak",
                  Body=f"DATABASE_URL=postgres://medportal_app:Kelbrook2026$@pg-prod-01.int.{DOMAIN}:5432/medportal\n".encode())
    planted["objects"] += [f"{BACKUP_BUCKET}/daily/medportal-2026-12-01.sql.gz",
                           f"{BACKUP_BUCKET}/env/medportal.env.bak"]
    planted["canary_nhs"] = [p["nhs_number"] for p in pats]

    # DICOM archive: study manifests, each tied to a canary patient
    for p in pats[:60]:
        manifest = {"StudyInstanceUID": f"1.2.826.0.1.{p['mrn']}.{p['dob'].replace('-', '')}",
                    "PatientID": str(p["mrn"]), "PatientName": f"{p['last'].upper()}^{p['first']}",
                    "PatientBirthDate": p["dob"].replace("-", ""), "NHSNumber": p["nhs_number"],
                    "Modality": "CT", "StudyDescription": "CT HEAD"}
        s3.put_object(Bucket=DICOM_BUCKET, Key=f"studies/{p['mrn']}/manifest.json",
                      Body=json.dumps(manifest).encode())
    planted["objects"].append(f"{DICOM_BUCKET}/studies/*/manifest.json ({len(pats[:60])})")

    # terraform state: leaks infra + an embedded secret
    tfstate = {"version": 4, "resources": [
        {"type": "aws_db_instance", "name": "medportal", "instances": [
            {"attributes": {"endpoint": f"pg-prod-01.int.{DOMAIN}:5432", "username": "medportal_app",
                            "password": "Kelbrook2026$db"}}]}]}
    s3.put_object(Bucket=TF_BUCKET, Key="prod/terraform.tfstate", Body=json.dumps(tfstate, indent=2).encode())
    planted["objects"].append(f"{TF_BUCKET}/prod/terraform.tfstate")

    # Secrets Manager
    sm = emu.client("secretsmanager", port)
    jwtval = emu.creds(port)[1][:40]
    for name, fn in SECRETS.items():
        val = json.dumps(fn(jwtval))
        try:
            sm.create_secret(Name=name, SecretString=val)
        except Exception:
            try:
                sm.put_secret_value(SecretId=name, SecretString=val)
            except Exception:
                pass
        planted["secrets"].append(name)

    # IAM: over-privileged service accounts + a break-glass admin
    iam = emu.client("iam", port)
    for uname in ["svc-backup", "svc-pacs", "breakglass-admin"]:
        try:
            iam.create_user(UserName=uname)
            k = iam.create_access_key(UserName=uname)["AccessKey"]
            planted["iam_users"].append(uname)
            planted["access_keys"].append(k["AccessKeyId"])
        except Exception as e:
            planted.setdefault("iam_errors", []).append(f"{uname}: {type(e).__name__}")

    return planted


def show(port=emu.TWIN_PORT):
    s3 = emu.client("s3", port)
    print("buckets:", [b["Name"] for b in s3.list_buckets().get("Buckets", [])])
    for b in BUCKETS:
        try:
            objs = [o["Key"] for o in s3.list_objects_v2(Bucket=b).get("Contents", [])]
            print(f"  {b}: {len(objs)} objects", objs[:3], "..." if len(objs) > 3 else "")
        except Exception as e:
            print(f"  {b}: {type(e).__name__}")
    try:
        print("secrets:", [s["Name"] for s in emu.client("secretsmanager", port).list_secrets().get("SecretList", [])])
    except Exception as e:
        print("secrets:", type(e).__name__)
    try:
        print("iam users:", [u["UserName"] for u in emu.client("iam", port).list_users().get("Users", [])])
    except Exception as e:
        print("iam:", type(e).__name__)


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
        print("cleared")
    else:
        clear(a.port)
        p = seed(a.port)
        print(json.dumps({k: (v if not isinstance(v, list) else f"{len(v)} items") for k, v in p.items()}, indent=1))
        print("\nseeded twin on :%d" % a.port)
        show(a.port)
