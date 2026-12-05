"""JSON-backed database: users, incidents and reports."""
import json
import os
from datetime import datetime

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
FILES = {n: os.path.join(DATA_DIR, f"{n}.json") for n in ("users", "incidents", "reports")}


def load(name):
    try:
        with open(FILES[name], "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def save(name, data):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(FILES[name], "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def init():
    """Create empty files and a demo expert account on first run."""
    from auth import make_user  # local import avoids circular dependency
    for name in FILES:
        if not os.path.exists(FILES[name]):
            save(name, [])
    users = load("users")
    if not any(u["role"] == "expert" for u in users):
        users.append(make_user("Eve", "Expert", "expert@gcsec.com", "07000000000",
                               "GCSec", "Expert12345", "expert"))
        save("users", users)


def add_incident(client, fields):
    incidents = load("incidents")
    inc = {
        "id": f"INC-{len(incidents) + 1:04d}",
        "client_id": client["id"],
        "client_name": f"{client['forename']} {client['surname']}",
        "organisation": client["organisation"],
        "status": "Pending",
        "assigned_to": "",
        "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
        **fields,
    }
    incidents.append(inc)
    save("incidents", incidents)
    return inc


def add_report(incident_id, expert, findings, recommendations):
    reports = load("reports")
    reports.append({"incident_id": incident_id, "expert": expert, "findings": findings,
                    "recommendations": recommendations,
                    "date": datetime.now().strftime("%Y-%m-%d %H:%M")})
    save("reports", reports)
    incidents = load("incidents")
    for inc in incidents:
        if inc["id"] == incident_id:
            inc["status"], inc["assigned_to"] = "Resolved", expert
    save("incidents", incidents)


def get_report(incident_id):
    return next((r for r in load("reports") if r["incident_id"] == incident_id), None)