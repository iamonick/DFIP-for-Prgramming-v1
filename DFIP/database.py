"""Database module for the Digital Forensic Investigation Portal (DFIP).
 
Stores users, incidents and reports as JSON files inside the ``data``
folder. It provides functions to load and save those files, to create
incidents and reports, and to validate the date entered for an incident.
"""
import json
import os
import sys
from datetime import date, datetime
 
 
def app_folder():
    """Return the folder the program runs from.
 
    When packaged as an .exe this is the folder containing the .exe, so
    the JSON data files are saved next to it and survive between runs.
    When run as a normal script it is the folder containing this file.
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))
 
 
def resource_path(relative_path):
    """Return the path of a read-only file bundled with the program.
 
    A packaged .exe unpacks bundled files into a temporary folder
    (sys._MEIPASS). When run as a script the normal folder is used.
    """
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative_path)
 
 
DATA_DIR = os.path.join(app_folder(), "data")
FILES = {
    name: os.path.join(DATA_DIR, f"{name}.json")
    for name in ("users", "incidents", "reports")
}
 
 
def load(name):
    """Return the list stored in the named JSON file.
 
    An empty list is returned if the file is missing or not valid JSON.
    """
    try:
        with open(FILES[name], "r", encoding="utf-8") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        return []
 
 
def save(name, data):
    """Write ``data`` to the named JSON file, creating the folder if needed."""
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(FILES[name], "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
 
 
def init():
    """Create empty data files and a demo expert account on first run.
 
    The expert is only created when no expert exists in the user file.
    """
    # Imported here to avoid a circular import (auth imports database).
    from auth import make_user
 
    for name in FILES:
        if not os.path.exists(FILES[name]):
            save(name, [])
    users = load("users")
    if not any(user["role"] == "expert" for user in users):
        users.append(make_user(
            "Eve", "Expert", "expert@gcsec.com", "07000000000",
            "GCSec", "Expert@123", "expert"))
        save("users", users)
 
 
def validate_incident_date(text):
    """Check an incident date typed in the format YYYY-MM-DD.
 
    Returns None when the date is a real calendar date that is today or
    earlier. Otherwise returns a message explaining what is wrong.
    """
    try:
        incident_date = datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        return "Use the format YYYY-MM-DD with a real calendar date."
    if incident_date > date.today():
        return "The incident date cannot be in the future."
    return None
 
 
def add_incident(client, fields):
    """Create a new Pending incident for ``client`` and save it.
 
    ``fields`` holds the values from the incident form. The new incident
    dictionary is returned.
    """
    incidents = load("incidents")
    incident = {
        "id": f"INC-{len(incidents) + 1:04d}",
        "client_id": client["id"],
        "client_name": f"{client['forename']} {client['surname']}",
        "organisation": client["organisation"],
        "status": "Pending",
        "assigned_to": "",
        "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
        **fields,
    }
    incidents.append(incident)
    save("incidents", incidents)
    return incident
 
 
def add_report(incident_id, expert, findings, recommendations):
    """Save an expert's report and mark the incident as Resolved."""
    reports = load("reports")
    reports.append({
        "incident_id": incident_id,
        "expert": expert,
        "findings": findings,
        "recommendations": recommendations,
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
    })
    save("reports", reports)
    incidents = load("incidents")
    for incident in incidents:
        if incident["id"] == incident_id:
            incident["status"] = "Resolved"
            incident["assigned_to"] = expert
    save("incidents", incidents)
 
 
def get_report(incident_id):
    """Return the report for an incident, or None if none exists yet."""
    for report in load("reports"):
        if report["incident_id"] == incident_id:
            return report
    return None