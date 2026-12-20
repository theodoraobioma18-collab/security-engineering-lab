import os
import csv
import sys
from datetime import datetime, timedelta, timezone
import requests
from pathlib import Path
from dotenv import load_dotenv

# --- 1. Load credentials from the .env file (never hard-code secrets) ---
load_dotenv(Path(__file__).with_name(".env"))   # load graph/.env, no matter where you run from
TENANT_ID = os.getenv("TENANT_ID")
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")

if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
    sys.exit("Missing TENANT_ID, CLIENT_ID, or CLIENT_SECRET in .env")

# --- 2. Get a Microsoft Graph access token (client-credentials flow) ---
def get_token():
    url = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "https://graph.microsoft.com/.default",
    }
    resp = requests.post(url, data=data, timeout=30)
    if resp.status_code != 200:
        print("Token request failed:", resp.status_code)
        print(resp.text)              # shows the exact AADSTS reason
    resp.raise_for_status()
    return resp.json()["access_token"]

# --- 3. Ask Graph for failed sign-ins in the last 24 hours ---
def get_failed_signins(token):
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
    params = {
        "$filter": f"createdDateTime ge {since} and status/errorCode ne 0",
        "$top": 100,
    }
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(url, headers=headers, params=params, timeout=30)
    resp.raise_for_status()
    return resp.json().get("value", [])

# --- 4. Write the results to a CSV file ---
def save_csv(signins, path="signins.csv"):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["Time", "User", "IP", "App", "ErrorCode", "FailureReason", "City", "Country"])
        for s in signins:
            status = s.get("status", {})
            loc = s.get("location", {})
            writer.writerow([
                s.get("createdDateTime", ""),
                s.get("userPrincipalName", ""),
                s.get("ipAddress", ""),
                s.get("appDisplayName", ""),
                status.get("errorCode", ""),
                status.get("failureReason", ""),
                loc.get("city", ""),
                loc.get("countryOrRegion", ""),
            ])
    return path

# --- 5. Tie it together ---
def main():
    print("Getting token...")
    token = get_token()

    # Sign-in logs need AuditLog.Read.All + an Entra ID P1/P2 license (a free
    # tenant lacks this). get_failed_signins() above is ready for a licensed
    # tenant. For this lab we query directory users, which works with the app's
    # existing User.ReadWrite.All permission.
    print("Querying directory users...")
    users = get_users(token)
    path = save_users_csv(users)
    print(f"Saved {len(users)} users to {path}")

# --- 3b. (Works on a free tenant) List directory users ---
def get_users(token):
    url = "https://graph.microsoft.com/v1.0/users"
    params = {"$select": "displayName,userPrincipalName,accountEnabled,userType", "$top": 100}
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(url, headers=headers, params=params, timeout=30)
    resp.raise_for_status()
    return resp.json().get("value", [])

def save_users_csv(users, path="users.csv"):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["DisplayName", "UserPrincipalName", "AccountEnabled", "UserType"])
        for u in users:
            w.writerow([u.get("displayName",""), u.get("userPrincipalName",""),
                        u.get("accountEnabled",""), u.get("userType","")])
    return path

if __name__ == "__main__":
    main()