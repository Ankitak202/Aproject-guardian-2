import sys
import re
import json
import pandas as pd

PHONE_PATTERN = re.compile(r"\b\d{10}\b")
AADHAR_PATTERN = re.compile(r"\b\d{12}\b")
PASSPORT_PATTERN = re.compile(r"\b[A-PR-WYa-pr-wy][1-9]\d{6}\b")  
UPI_PATTERN = re.compile(r"\b[\w\.-]+@[a-zA-Z]{2,}\b")
EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}\b")
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def mask_phone(phone):
    return phone[:2] + "XXXXXX" + phone[-2:]

def mask_aadhar(aadhar):
    return "XXXX-XXXX-" + aadhar[-4:]

def mask_passport(passport):
    return passport[0] + "XXXXXX"

def mask_upi(upi):
    return upi[:2] + "XXXX@" + upi.split("@")[1]

def mask_email(email):
    parts = email.split("@")
    name = parts[0]
    masked_name = name[:2] + "XXX"
    return masked_name + "@" + parts[1]

def mask_ip(ip):
    return "XXX.XXX.XXX." + ip.split(".")[-1]

def mask_name(name):
    parts = name.split(" ")
    return " ".join([p[0] + "XXX" for p in parts if p])

def mask_generic(value):
    return "[REDACTED_PII]"

def detect_and_redact(record_json):
    is_pii = False
    redacted = {}

    try:
        data = json.loads(record_json)
    except:
        return record_json, False  

    combinatorial_hits = set()

    for key, value in data.items():
        if not isinstance(value, str):
            redacted[key] = value
            continue
        if PHONE_PATTERN.fullmatch(value):
            redacted[key] = mask_phone(value)
            is_pii = True
        elif AADHAR_PATTERN.fullmatch(value):
            redacted[key] = mask_aadhar(value)
            is_pii = True
        elif PASSPORT_PATTERN.fullmatch(value):
            redacted[key] = mask_passport(value)
            is_pii = True
        elif UPI_PATTERN.fullmatch(value):
            redacted[key] = mask_upi(value)
            is_pii = True
        elif EMAIL_PATTERN.fullmatch(value):
            redacted[key] = mask_email(value)
            combinatorial_hits.add("email")
        elif IP_PATTERN.fullmatch(value):
            redacted[key] = mask_ip(value)
            combinatorial_hits.add("ip_address")
        elif key.lower() in ["name", "first_name", "last_name"]:
            redacted[key] = mask_name(value)
            combinatorial_hits.add("name")
        elif key.lower() in ["address", "city", "state", "pin_code"]:
            redacted[key] = mask_generic(value)
            combinatorial_hits.add("address")
        else:
            redacted[key] = value
    if len(combinatorial_hits) >= 2:
        is_pii = True
    else:
        for key, value in data.items():
            if key in redacted and redacted[key] != value:
                if not is_pii:  
                    redacted[key] = value

    return json.dumps(redacted), is_pii
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py input.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = "redacted_output_candidate_full_name.csv"

    df = pd.read_csv(input_file)

    redacted_rows = []
    for _, row in df.iterrows():
        record_id = row["record_id"]
        record_json = row["data_json"]

        redacted_json, is_pii = detect_and_redact(record_json)
        redacted_rows.append({
            "record_id": record_id,
            "redacted_data_json": redacted_json,
            "is_pii": is_pii
        })

    out_df = pd.DataFrame(redacted_rows)
    out_df.to_csv(output_file, index=False)
    print(f"Redacted file written to {output_file}")

if __name__ == "__main__":
    main()
