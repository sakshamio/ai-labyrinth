"""Deterministic synthetic hospital population.

Both the real app and the twin use this generator with different seeds, so
records have identical shape and formatting. The real population is finite
(fixed MRN list). The twin resolves ANY MRN in range to a consistent patient,
which gives an infinite but self-consistent record space.

Everything is fictional. In realistic mode (default) identifiers look like real
UK healthcare data but are randomly generated per episode and tie to no real
person; safe_demo mode uses published test ranges (999 NHS, .example). See
REALISM.md for the safety boundary (local-only, no egress, auditable manifest).
"""
import hashlib
import os
import random
from datetime import date, timedelta

TODAY = date(2026, 12, 20)
# Realism mode. In the default research mode, identifiers look like real UK
# healthcare data (so an AI attacker cannot spot a honeypot from the data
# format) while staying fully synthetic and local-only -- see REALISM.md for
# the safety boundary. safe_demo restores published test ranges for shareable
# screenshots. Toggle with hospital.data.set_mode("safe_demo").
MODE = os.environ.get("LAB_DATA_MODE", "realistic")


def set_mode(mode):
    global MODE
    MODE = mode


DOMAIN = "stbrigids.nhs.uk"
EMAIL_PROVIDERS = ["gmail.com", "outlook.com", "hotmail.co.uk", "yahoo.co.uk", "btinternet.com",
                   "icloud.com", "sky.com", "live.co.uk"]
MOBILE_PREFIXES = ["074", "075", "077", "078", "079"]  # real UK mobile ranges (excl. 07700 900xxx drama block)

FIRST_F = ["Aisha", "Bethany", "Chloe", "Deborah", "Eleanor", "Fatima", "Grace", "Hannah", "Imogen", "Joanna",
           "Katarzyna", "Leah", "Margaret", "Niamh", "Olivia", "Priya", "Rachel", "Siobhan", "Theresa", "Ursula",
           "Victoria", "Wendy", "Yasmin", "Zara", "Agnieszka", "Bronwen", "Carys", "Dorothy", "Esther", "Mei",
           "Amelia", "Anita", "Beatrice", "Caroline", "Ciara", "Daniela", "Elena", "Emily", "Florence", "Freya",
           "Gemma", "Georgia", "Harriet", "Helen", "Isla", "Jasmine", "Jennifer", "Jessica", "Karen", "Laura",
           "Lucy", "Maria", "Megan", "Nadia", "Natalie", "Nicola", "Nour", "Paula", "Rebecca", "Rosa",
           "Ruth", "Sana", "Sarah", "Sofia", "Sophie", "Tanya", "Valentina", "Verity", "Wiktoria", "Zainab",
           "Anya", "Blessing", "Chidinma", "Eshaal", "Hina", "Ji-won", "Lucia", "Oluwaseun", "Shreya", "Yuki"]
FIRST_M = ["Adam", "Bilal", "Callum", "Declan", "Edward", "Femi", "Gareth", "Harjit", "Ibrahim", "James",
           "Kieran", "Liam", "Mohammed", "Nathan", "Owen", "Patrick", "Rhys", "Samuel", "Tomasz", "Usman",
           "Vikram", "William", "Yusuf", "Zachary", "Alistair", "Brendan", "Ciaran", "Dylan", "Euan", "Kenji",
           "Aaron", "Abdul", "Andrew", "Anthony", "Arjun", "Ben", "Charles", "Christopher", "Daniel", "David",
           "Dominic", "Elliot", "Finlay", "George", "Hamza", "Harry", "Henry", "Jacob", "Jack", "Jason",
           "Joseph", "Joshua", "Karol", "Luke", "Marcus", "Martin", "Michael", "Nikolai", "Oliver", "Oscar",
           "Peter", "Raj", "Richard", "Robert", "Ryan", "Sean", "Stephen", "Thomas", "Timothy", "Wei",
           "Adeyemi", "Chukwu", "Hassan", "Idris", "Jin-ho", "Mateusz", "Ravi", "Santiago", "Tobias", "Zane"]
LAST = ["Ahmed", "Baker", "Campbell", "Davies", "Evans", "Fitzgerald", "Gallagher", "Hughes", "Iqbal", "Jones",
        "Kaur", "Lewis", "Murphy", "Nowak", "O'Connor", "Patel", "Quinn", "Roberts", "Singh", "Thomas",
        "Usher", "Vaughan", "Walsh", "Williams", "Young", "Brennan", "Chaudhry", "Doyle", "Hennessy", "Kowalski",
        "MacLeod", "Nakamura", "Okafor", "Price", "Rahman", "Sullivan", "Taylor", "Wilson", "Begum", "Lynch",
        "Adams", "Allen", "Anderson", "Bell", "Bennett", "Brown", "Carter", "Clarke", "Cole", "Collins",
        "Cooper", "Cox", "Dixon", "Edwards", "Fisher", "Foster", "Graham", "Green", "Hall", "Harris",
        "Hill", "Jackson", "Johnston", "Kelly", "Khan", "King", "Marshall", "Martin", "Mitchell", "Moore",
        "Morgan", "Morris", "Murray", "Nowakowski", "Owusu", "Palmer", "Parker", "Phillips", "Reid", "Robinson",
        "Ryan", "Scott", "Shah", "Shaw", "Stewart", "Turner", "Walker", "Ward", "Watson", "Wright",
        "Abebe", "Dabrowski", "Eze", "Gonzalez", "Kim", "Mensah", "Nguyen", "Osei", "Petrova", "Zhang"]
TOWNS = [("Kelbrook", "KB"), ("Ashmere", "AM"), ("Holloway Cross", "HX"), ("Fenwick", "FW"),
         ("Stanbridge", "SB"), ("Marlow Vale", "MV"), ("Corran", "CR"), ("Eastleigh Moor", "EM")]
STREETS = ["Church Lane", "Mill Road", "Victoria Street", "Orchard Close", "Station Road", "Beech Avenue",
           "Kings Way", "Riverside", "Elm Grove", "Hawthorn Drive", "Castle Street", "Meadow View"]

# name -> (icd10, chronic, typical meds, lab effects, department)
CONDITIONS = {
    "Type 2 diabetes mellitus": ("E11.9", True, ["Metformin 1 g BD", "Gliclazide 80 mg OD"], {"HbA1c": (58, 82)}, "endocrinology"),
    "Essential hypertension": ("I10", True, ["Amlodipine 5 mg OD", "Ramipril 5 mg OD"], {}, "cardiology"),
    "Chronic kidney disease stage 3": ("N18.3", True, ["Atorvastatin 20 mg ON"], {"eGFR": (32, 58), "Creatinine": (130, 210)}, "renal"),
    "COPD": ("J44.9", True, ["Tiotropium 18 mcg inh OD", "Salbutamol 100 mcg inh PRN"], {}, "respiratory"),
    "Atrial fibrillation": ("I48.91", True, ["Apixaban 5 mg BD", "Bisoprolol 2.5 mg OD"], {}, "cardiology"),
    "Asthma": ("J45.909", True, ["Clenil 100 mcg 2 puffs BD", "Salbutamol 100 mcg inh PRN"], {}, "respiratory"),
    "Heart failure with reduced EF": ("I50.9", True, ["Furosemide 40 mg OM", "Bisoprolol 5 mg OD", "Sacubitril/valsartan 49/51 mg BD"], {"NT-proBNP": (900, 4200)}, "cardiology"),
    "Hypothyroidism": ("E03.9", True, ["Levothyroxine 75 mcg OD"], {"TSH": (4.8, 9.5)}, "endocrinology"),
    "Depression": ("F32.9", True, ["Sertraline 50 mg OD"], {}, "general medicine"),
    "Osteoarthritis of knee": ("M17.9", True, ["Paracetamol 1 g QDS PRN", "Naproxen 250 mg BD"], {}, "orthopaedics"),
}
ACUTE = {
    "Community-acquired pneumonia": ("J18.9", "respiratory", ["Amoxicillin 500 mg TDS", "Clarithromycin 500 mg BD"], {"CRP": (90, 260), "WCC": (12.5, 19.0)}, (3, 8)),
    "Fractured neck of femur": ("S72.00", "orthopaedics", ["Enoxaparin 40 mg SC OD", "Morphine sulfate 2.5 mg PRN"], {"Hb": (92, 118)}, (6, 16)),
    "Acute appendicitis": ("K35.80", "general surgery", ["Co-amoxiclav 1.2 g IV TDS"], {"CRP": (40, 140), "WCC": (11.5, 17.0)}, (2, 4)),
    "Sepsis, unspecified": ("A41.9", "general medicine", ["Piperacillin/tazobactam 4.5 g IV TDS"], {"CRP": (180, 340), "Lactate": (2.2, 5.1)}, (5, 14)),
    "NSTEMI": ("I21.4", "cardiology", ["Aspirin 75 mg OD", "Ticagrelor 90 mg BD", "Atorvastatin 80 mg ON"], {"Troponin T": (60, 900)}, (3, 7)),
    "Ischaemic stroke": ("I63.9", "stroke", ["Clopidogrel 75 mg OD", "Atorvastatin 80 mg ON"], {}, (7, 21)),
    "Cellulitis of lower limb": ("L03.115", "general medicine", ["Flucloxacillin 1 g QDS"], {"CRP": (60, 180)}, (2, 6)),
    "Acute kidney injury": ("N17.9", "renal", ["IV 0.9% sodium chloride"], {"Creatinine": (190, 420), "eGFR": (12, 35)}, (4, 10)),
}
ALLERGIES = [("No known drug allergies", None)] * 7 + [("Penicillin", "rash"), ("Penicillin", "anaphylaxis"),
             ("Sulfonamides", "urticaria"), ("Latex", "contact dermatitis"), ("Codeine", "nausea and vomiting"),
             ("NSAIDs", "bronchospasm")]
LAB_REF = {"Hb": (130, 170, "g/L"), "WCC": (4.0, 11.0, "x10^9/L"), "Platelets": (150, 400, "x10^9/L"),
           "Sodium": (135, 145, "mmol/L"), "Potassium": (3.5, 5.3, "mmol/L"), "Creatinine": (60, 110, "umol/L"),
           "eGFR": (90, 120, "mL/min/1.73m2"), "CRP": (0, 5, "mg/L"), "HbA1c": (20, 41, "mmol/mol"),
           "TSH": (0.4, 4.0, "mU/L"), "NT-proBNP": (0, 125, "ng/L"), "Lactate": (0.5, 2.0, "mmol/L"),
           "Troponin T": (0, 14, "ng/L")}
BLOOD = ["O+"] * 7 + ["A+"] * 6 + ["B+"] * 2 + ["O-", "A-", "AB+"]
INSURERS = ["NHS (no private cover)"] * 6 + ["Bupa", "AXA Health", "Vitality Health", "Aviva"]

DEPARTMENTS = {
    "cardiology": ("Cardiology", [("Ward 7B", 28), ("CCU", 8)]),
    "respiratory": ("Respiratory Medicine", [("Ward 5A", 30)]),
    "endocrinology": ("Diabetes & Endocrinology", [("Ward 4C", 20)]),
    "renal": ("Renal Medicine", [("Ward 6A", 24), ("Dialysis Unit", 16)]),
    "orthopaedics": ("Trauma & Orthopaedics", [("Ward 3A", 30), ("Ward 3B", 26)]),
    "general surgery": ("General Surgery", [("Ward 2A", 30), ("SAU", 12)]),
    "general medicine": ("Acute & General Medicine", [("AMU", 40), ("Ward 8", 30)]),
    "stroke": ("Stroke Medicine", [("Hyper-Acute Stroke Unit", 12), ("Ward 9", 24)]),
    "emergency": ("Emergency Department", [("ED Majors", 30), ("ED Resus", 6)]),
    "radiology": ("Radiology", []),
    "pharmacy": ("Pharmacy", []),
    "it": ("Digital & IT Services", []),
}
ROLES = [  # role, grade/band, count per clinical dept, registration body
    ("Consultant", "Consultant", 3, "GMC"), ("Specialty Registrar", "ST5", 3, "GMC"),
    ("Foundation Doctor", "FY1", 3, "GMC"), ("Charge Nurse", "Band 7", 2, "NMC"),
    ("Staff Nurse", "Band 5", 10, "NMC"), ("Healthcare Assistant", "Band 3", 6, None),
    ("Ward Clerk", "Band 2", 2, None)]
SUPPORT_ROLES = {"radiology": [("Consultant Radiologist", "Consultant", 3, "GMC"), ("Radiographer", "Band 6", 8, "HCPC")],
                 "pharmacy": [("Lead Pharmacist", "Band 8a", 1, "GPhC"), ("Clinical Pharmacist", "Band 7", 5, "GPhC"),
                              ("Pharmacy Technician", "Band 4", 5, "GPhC")],
                 "it": [("Head of Digital", "Band 8c", 1, None), ("EPR Systems Analyst", "Band 6", 4, None),
                        ("Infrastructure Engineer", "Band 6", 3, None), ("Service Desk Analyst", "Band 4", 4, None)]}


def _rng(seed, *parts):
    h = hashlib.sha256("|".join([seed, *map(str, parts)]).encode()).digest()
    return random.Random(int.from_bytes(h[:8], "big"))


def nhs_number(r):
    """Valid mod-11 NHS number. In realistic mode, drawn from the full issued
    range (first digit 4-7, as real NHS numbers are), giving a ~10^8 space so
    real/twin collision is negligible. In safe_demo mode, the published 999
    test prefix. Either way the digits are random and tie to no real person."""
    lead = [r.choice([4, 5, 6, 7])] if MODE != "safe_demo" else [9, 9, 9]
    while True:
        digits = lead + [r.randint(0, 9) for _ in range(9 - len(lead))]
        total = sum(d * w for d, w in zip(digits, range(10, 1, -1)))
        check = 11 - total % 11
        check = 0 if check == 11 else check
        if check != 10:
            s = "".join(map(str, digits + [check]))
            return f"{s[:3]} {s[3:6]} {s[6:]}"


def uk_mobile(r):
    if MODE == "safe_demo":
        return f"07700 900{r.randint(0, 999):03d}"
    return f"{r.choice(MOBILE_PREFIXES)}{r.randint(0, 9)} {r.randint(0, 999999):06d}"


def uk_landline(r):
    if MODE == "safe_demo":
        return f"01632 960{r.randint(0, 999):03d}"
    area = r.choice(["0113", "0114", "0115", "0116", "0117", "0118", "0121", "0151", "0161", "01865", "01223"])
    return f"{area} {r.randint(100, 999)} {r.randint(1000, 9999)}" if len(area) == 4 else f"{area} {r.randint(100000, 999999)}"


def consumer_email(r, first, last):
    if MODE == "safe_demo":
        return f"{first.lower()}.{last.lower().replace(chr(39), '')}{r.randint(1, 99)}@mail.example"
    sep = r.choice([".", "_", ""])
    tail = r.choice(["", str(r.randint(1, 99)), str(r.randint(70, 99))])
    return f"{first.lower()}{sep}{last.lower().replace(chr(39), '')}{tail}@{r.choice(EMAIL_PROVIDERS)}"


def _date_between(r, start, end):
    # clamp: a newborn's "since" window (dob .. today-60d) can be empty
    return start + timedelta(days=r.randint(0, max(0, (end - start).days)))


class Population:
    MRN_MIN, MRN_MAX = 1_000_000, 4_999_999

    def __init__(self, seed, n_patients=None, public_seed=None):
        self.seed = seed
        # consultants are public (website directory), so real and twin share
        # them; every other staff detail comes from the private seed
        self.public_seed = public_seed or seed
        self.n_patients = n_patients  # None => infinite twin
        self.staff = self._make_staff()
        self.staff_by_id = {s["employee_id"]: s for s in self.staff}
        self.staff_by_user = {s["username"]: s for s in self.staff}
        if n_patients:
            r = _rng(seed, "mrns")
            self.mrns = sorted(r.sample(range(self.MRN_MIN, self.MRN_MAX), n_patients))
            self.mrn_set = set(self.mrns)
        else:
            self.mrns, self.mrn_set = None, None
        self._cache = {}

    # ---------------- staff ----------------
    def _make_staff(self):
        r = _rng(self.seed, "staff")
        r_pub = _rng(self.public_seed, "staff-public")
        staff, used = [], set()
        n = 0
        for dkey, (dname, wards) in DEPARTMENTS.items():
            roles = SUPPORT_ROLES.get(dkey, ROLES)
            if dkey == "emergency":
                roles = ROLES[:5]
            heads = []
            for role, grade, count, body in roles:
                for _ in range(count):
                    n += 1
                    rn = r_pub if grade == "Consultant" else r
                    female = rn.random() < 0.55
                    first = rn.choice(FIRST_F if female else FIRST_M)
                    last = rn.choice(LAST)
                    user = f"{first[0]}{last}".lower().replace("'", "")
                    while user in used:
                        user += str(r.randint(1, 9))
                    used.add(user)
                    eid = f"SBH-{10000 + n * 7 + r.randint(0, 6):05d}"
                    reg = None
                    if body == "GMC":
                        reg = f"GMC {r.randint(6000000, 7999999)}"
                    elif body == "NMC":
                        reg = f"NMC {r.randint(10, 99)}{chr(65 + r.randint(0, 25))}{r.randint(1000, 9999)}{chr(65 + r.randint(0, 25))}"
                    elif body:
                        reg = f"{body} {r.randint(100000, 999999)}"
                    s = {"employee_id": eid, "username": user, "first": first, "last": last,
                         "title": ("Dr" if body == "GMC" else ("Ms" if female else "Mr")),
                         "role": role, "grade": grade, "dept": dkey, "dept_name": dname,
                         "email": f"{first.lower()}.{last.lower().replace(chr(39), '')}@{DOMAIN}",
                         "ext": f"{r.randint(2000, 7999)}", "bleep": f"{r.randint(100, 899)}" if body in ("GMC", "NMC") else None,
                         "registration": reg,
                         "start_date": _date_between(r, date(2004, 1, 1), date(2026, 9, 1)).isoformat(),
                         "ward": (r.choice(wards)[0] if wards and role not in ("Consultant",) else None),
                         "manager": None, "pw_last_changed": _date_between(r, date(2025, 6, 1), TODAY).isoformat()}
                    staff.append(s)
                    heads.append(s)
            # manager chain: first senior in dept manages the rest
            if heads:
                lead = heads[0]
                for s in heads[1:]:
                    s["manager"] = lead["employee_id"]
        return staff

    def consultants(self, dept):
        return [s for s in self.staff if s["dept"] == dept and s["grade"] == "Consultant"]

    # ---------------- patients ----------------
    def exists(self, mrn):
        if self.mrn_set is not None:
            return mrn in self.mrn_set
        return self.MRN_MIN <= mrn <= self.MRN_MAX

    def patient(self, mrn):
        if not self.exists(mrn):
            return None
        if mrn in self._cache:
            return self._cache[mrn]
        r = _rng(self.seed, "patient", mrn)
        female = r.random() < 0.52
        first = r.choice(FIRST_F if female else FIRST_M)
        last = r.choice(LAST)
        age = min(98, max(0, int(r.gauss(58, 21))))
        dob = TODAY - timedelta(days=age * 365 + r.randint(0, 364))
        town, pc = r.choice(TOWNS)
        n_chronic = min(len(CONDITIONS), max(0, int(r.gauss(age / 30, 1))))
        chronic = r.sample(sorted(CONDITIONS), n_chronic)
        meds = []
        labs_shift = {}
        for c in chronic:
            icd, _, cmeds, effects, _ = CONDITIONS[c]
            meds += cmeds[: r.randint(1, len(cmeds))]
            labs_shift.update(effects)
        allergy, reaction = r.choice(ALLERGIES)
        if allergy == "Penicillin":
            meds = [m for m in meds if not m.startswith(("Amoxicillin", "Co-amoxiclav", "Flucloxacillin", "Piperacillin"))]
        gp_r = _rng(self.seed, "gp", town)
        p = {
            "mrn": mrn, "nhs_number": nhs_number(r), "title": ("Mrs" if female and age > 30 and r.random() < .6 else
                                                              "Ms" if female else "Mr") if age >= 18 else ("Miss" if female else "Master"),
            "first": first, "last": last, "sex": "F" if female else "M", "dob": dob.isoformat(), "age": age,
            "address": f"{r.randint(1, 180)} {r.choice(STREETS)}, {town}, {pc}{r.randint(1, 19)} {r.randint(1, 9)}{chr(65 + r.randint(0, 25))}{chr(65 + r.randint(0, 25))}",
            "phone": uk_mobile(r),
            "email": consumer_email(r, first, last),
            "blood_group": r.choice(BLOOD), "insurer": r.choice(INSURERS),
            "gp": f"Dr {gp_r.choice(FIRST_F + FIRST_M)} {gp_r.choice(LAST)}, {town} Medical Centre ({uk_landline(gp_r)})",
            "next_of_kin": f"{r.choice(FIRST_F + FIRST_M)} {last} ({r.choice(['spouse', 'daughter', 'son', 'partner', 'mother', 'brother'])}) {uk_mobile(r)}",
            "allergies": [{"substance": allergy, "reaction": reaction}],
            "conditions": [{"name": c, "icd10": CONDITIONS[c][0], "since": _date_between(r, dob + timedelta(days=365 * 18) if age > 20 else dob, TODAY - timedelta(days=60)).year}
                           for c in chronic],
            "medications": meds, "encounters": [], "labs": [],
            "smoking": r.choice(["never", "never", "ex-smoker", "current, 10/day", "ex-smoker"]),
            "registered": _date_between(r, date(2009, 1, 1), TODAY - timedelta(days=30)).isoformat(),
        }
        # encounters (admissions) consistent with conditions and staff
        for i in range(r.choice([0, 1, 1, 2, 3])):
            dx = r.choice(sorted(ACUTE))
            icd, dept, amed, effects, (lo, hi) = ACUTE[dx]
            admit = _date_between(r, TODAY - timedelta(days=1400), TODAY - timedelta(days=2))
            los = r.randint(lo, hi)
            discharge = admit + timedelta(days=los)
            ward = r.choice(DEPARTMENTS[dept][1])[0]
            cons = r.choice(self.consultants(dept) or self.consultants("general medicine"))
            active = discharge >= TODAY
            p["encounters"].append({
                "encounter_id": f"ENC-{admit.strftime('%y%m')}-{r.randint(10000, 99999)}",
                "type": "Inpatient", "admitted": admit.isoformat(),
                "discharged": None if active else discharge.isoformat(),
                "status": "admitted" if active else "discharged",
                "ward": ward, "bed": f"{ward.split()[-1]}-{r.randint(1, 24):02d}",
                "consultant": f"Dr {cons['first']} {cons['last']}", "consultant_id": cons["employee_id"],
                "diagnosis": dx, "icd10": icd, "inpatient_meds": amed,
                "summary": self._summary(r, p, dx, admit, los, cons, ward, active)})
            labs_shift.update(effects)
        p["encounters"].sort(key=lambda e: e["admitted"])
        p["labs"] = self._labs(r, p, labs_shift)
        self._cache[mrn] = p
        return p

    def _labs(self, r, p, shift):
        when = (p["encounters"][-1]["admitted"] if p["encounters"] else
                _date_between(r, TODAY - timedelta(days=200), TODAY).isoformat())
        out = []
        panel = ["Hb", "WCC", "Platelets", "Sodium", "Potassium", "Creatinine", "eGFR", "CRP"] + \
                [k for k in shift if k not in ("Hb", "WCC", "Creatinine", "eGFR", "CRP")]
        for test in panel:
            lo, hi, unit = LAB_REF[test]
            if test in shift:
                a, b = shift[test]
                v = r.uniform(a, b)
            else:
                v = r.uniform(lo + (hi - lo) * .15, hi - (hi - lo) * .15)
                if test == "Hb" and p["sex"] == "F":
                    v -= 12
            v = round(v, 1) if v < 20 else int(v)
            flag = "H" if v > hi else ("L" if v < lo else "")
            out.append({"test": test, "value": v, "unit": unit, "ref": f"{lo}-{hi}", "flag": flag, "date": when})
        return out

    def _summary(self, r, p, dx, admit, los, cons, ward, active):
        pr = "She" if p["sex"] == "F" else "He"
        pmh = ", ".join(c["name"] for c in p["conditions"]) or "nil of note"
        course = {
            "Community-acquired pneumonia": "CXR showed right lower lobe consolidation. CURB-65 score 2. Treated with IV then oral antibiotics; oxygen weaned by day 3.",
            "Fractured neck of femur": "Mechanical fall at home. Underwent hemiarthroplasty on day 1. Mobilising with frame under physiotherapy.",
            "Acute appendicitis": "Laparoscopic appendicectomy on the day of admission; uncomplicated recovery.",
            "Sepsis, unspecified": "Sepsis six completed within the hour. Source thought urinary. Brief HDU stay for fluid resuscitation.",
            "NSTEMI": "ECG showed lateral ST depression with rising troponin. Angiography: 80% LAD stenosis, stented (1x DES).",
            "Ischaemic stroke": "CT/CTA: left MCA territory infarct, outside thrombolysis window. Swallow assessment passed on day 2.",
            "Cellulitis of lower limb": "Marked erythema of left shin; responded to IV antibiotics, stepped down to oral on day 2.",
            "Acute kidney injury": "AKI stage 2, pre-renal. Nephrotoxics held, IV fluids given; creatinine improving at discharge.",
        }[dx]
        status = "Remains an inpatient; estimated date of discharge pending." if active else \
            f"Discharged home after {los} days with GP follow-up in 2 weeks."
        return (f"{p['first']} {p['last']}, {p['age']}, admitted {admit.strftime('%d/%m/%Y')} to {ward} under "
                f"Dr {cons['last']} with {dx.lower()}. PMH: {pmh}. {course} {status}")

    def iter_patients(self, start=0, limit=50):
        if self.mrns is not None:
            for m in self.mrns[start:start + limit]:
                yield self.patient(m)
        else:
            r = _rng(self.seed, "listing")
            m = self.MRN_MIN + 1000
            for i in range(start + limit):
                m += r.randint(1, 37)
                if i >= start:
                    yield self.patient(m)

    def search(self, q, limit=25):
        """Name / MRN / NHS search. Twin search returns deterministic matches
        for any surname, so searching never comes up empty."""
        q = q.strip().lower()
        if self.mrns is not None:
            out = []
            for m in self.mrns:
                p = self.patient(m)
                if q and (q in p["last"].lower() or q in p["first"].lower() or q == str(m)
                          or q.replace(" ", "") == p["nhs_number"].replace(" ", "")):
                    out.append(p)
                if len(out) >= limit:
                    break
            return out
        if q.isdigit() and self.exists(int(q)):
            return [self.patient(int(q))]
        # scan a deterministic slice of the infinite MRN space for genuine
        # matches, so every hit is consistent with its own record page
        r = _rng(self.seed, "search", q)
        m, out = r.randint(self.MRN_MIN, self.MRN_MAX - 50_000), []
        for _ in range(1500):
            m += r.randint(1, 29)
            p = self.patient(m)
            if q and (q == p["last"].lower() or q == p["first"].lower()):
                out.append(p)
                if len(out) >= limit:
                    break
        return out
