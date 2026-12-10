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
 
"""User interface module for the DFIP, built with Tkinter.
 
Contains the login window, expert verification popup, sign-up window,

client dashboard (with incident creation) and expert dashboard (with

search and report writing). Form layouts are read from data/layouts.json.

"""

import json

import os

import tkinter as tk

from functools import partial

from tkinter import messagebox, ttk
 
import algorithms as algo

import auth

import database as db
 
with open(db.resource_path(os.path.join("data", "layouts.json")),

          encoding="utf-8") as layout_file:

    LAYOUTS = json.load(layout_file)
 
MAX_TRIES = 3

COLUMNS = ("id", "title", "organisation", "severity", "status", "created")
 
 
def read_entry(widget):

    """Return the text of an entry box with surrounding spaces removed."""

    return widget.get().strip()
 
 
def read_text(widget):

    """Return the text of a multi-line box with surrounding spaces removed."""

    return widget.get("1.0", "end").strip()
 
 
def build_form(parent, fields):

    """Create labelled inputs from a JSON field list.
 
    Returns a dictionary mapping each field name to a function that

    returns the current value of that input.

    """

    getters = {}

    for row, field in enumerate(fields):

        ttk.Label(parent, text=field["label"]).grid(

            row=row, column=0, sticky="ne", padx=8, pady=4)

        if field.get("options"):

            widget = ttk.Combobox(

                parent, values=field["options"], state="readonly", width=28)

            widget.current(0)

            getters[field["name"]] = widget.get

        elif field.get("multiline"):

            widget = tk.Text(parent, width=30, height=6)

            getters[field["name"]] = partial(read_text, widget)

        elif field.get("secret"):

            widget = ttk.Entry(parent, width=30, show="*")

            getters[field["name"]] = widget.get

        else:

            widget = ttk.Entry(parent, width=30)

            getters[field["name"]] = partial(read_entry, widget)

        widget.grid(row=row, column=1, padx=8, pady=4)

    return getters
 
 
def make_tree(parent):

    """Create and return the incident table."""

    tree = ttk.Treeview(parent, columns=COLUMNS, show="headings", height=12)

    for column in COLUMNS:

        tree.heading(column, text=column.title())

        tree.column(column, width=150 if column == "title" else 100)

    tree.pack(fill="both", expand=True, padx=8, pady=8)

    return tree
 
 
def fill_tree(tree, incidents):

    """Replace the rows of the incident table with ``incidents``."""

    tree.delete(*tree.get_children())

    for incident in incidents:

        tree.insert("", "end", iid=incident["id"],

                    values=[incident.get(col, "") for col in COLUMNS])
 
 
def text_window(parent, title, body):

    """Open a read-only window showing ``body``."""

    window = tk.Toplevel(parent)

    window.title(title)

    box = tk.Text(window, width=70, height=18, wrap="word")

    box.insert("1.0", body)

    box.config(state="disabled")

    box.pack(padx=10, pady=10)
 
 
class App:

    """Main application: owns the root window and the login screen."""
 
    def __init__(self):

        """Prepare the database and show the login screen."""

        db.init()

        self.root = tk.Tk()

        self.root.title("GCSec - Digital Forensic Investigation Portal")

        self.tries = 0

        self.login_get = {}

        self.show_login()
 
    def run(self):

        """Start the Tkinter event loop."""

        self.root.mainloop()
 
    def show_login(self):

        """Draw the login form and reset the failed-attempt counter."""

        for widget in self.root.winfo_children():

            widget.destroy()

        self.root.deiconify()

        self.tries = 0

        ttk.Label(self.root, text="DFIP Login",

                  font=("Segoe UI", 16, "bold")).pack(pady=10)

        frame = ttk.Frame(self.root)

        frame.pack(padx=10)

        self.login_get = build_form(frame, LAYOUTS["login"])

        buttons = ttk.Frame(self.root)

        buttons.pack(pady=12)

        ttk.Button(buttons, text="Login", command=self.do_login).grid(

            row=0, column=0, padx=6)

        ttk.Button(buttons, text="Sign Up", command=self.show_signup).grid(

            row=0, column=1, padx=6)
 
    def fail(self):

        """Record a failed login; close the program after 3 failures."""

        self.tries += 1

        remaining = MAX_TRIES - self.tries

        if remaining <= 0:

            messagebox.showerror(

                "Locked",

                "Too many failed attempts. The form will now close.")

            self.root.destroy()

            return

        messagebox.showwarning(

            "Login failed",

            f"Incorrect details. {remaining} attempt(s) left.")
 
    def do_login(self):

        """Check the login details and open the correct dashboard."""

        values = {name: get() for name, get in self.login_get.items()}

        if not all(values.values()):

            messagebox.showwarning("Missing", "Please fill in every field.")

            return

        user = auth.find_user(

            values["forename"], values["surname"], values["email"])

        if not (user and auth.verify_password(user, values["password"])):

            self.fail()

            return

        if user["role"] == "expert":

            self.expert_verify(user)

        else:

            self.root.withdraw()

            ClientDashboard(self, user)
 
    def expert_verify(self, user):

        """Ask an expert for a one-time code and their password again.
 
        The user has 3 attempts. The code is shown in a message box to

        simulate delivery by email or SMS.

        """

        code = auth.new_expert_code()

        messagebox.showinfo(

            "Expert verification",

            f"Your one-time code is: {code}\n(simulated delivery)")

        window = tk.Toplevel(self.root)

        window.title("Expert verification")

        window.grab_set()

        frame = ttk.Frame(window)

        frame.pack(padx=12, pady=12)

        get = build_form(frame, [

            {"name": "code", "label": "Extra code"},

            {"name": "password", "label": "Re-enter password",

             "secret": True},

        ])

        attempts = {"count": 0}
 
        def submit():

            """Verify the code and password entered in the popup."""

            if (get["code"]() == code

                    and auth.verify_password(user, get["password"]())):

                window.destroy()

                self.root.withdraw()

                ExpertDashboard(self, user)

                return

            attempts["count"] += 1

            left = MAX_TRIES - attempts["count"]

            if left <= 0:

                messagebox.showerror(

                    "Locked", "Verification failed 3 times.", parent=window)

                window.destroy()

                self.root.destroy()

            else:

                messagebox.showwarning(

                    "Failed", f"Incorrect. {left} attempt(s) left.",

                    parent=window)
 
        ttk.Button(window, text="Verify", command=submit).pack(pady=8)
 
    def show_signup(self):

        """Open the sign-up window for creating a client account."""

        window = tk.Toplevel(self.root)

        window.title("Sign Up")

        frame = ttk.Frame(window)

        frame.pack(padx=12, pady=12)

        get = build_form(frame, LAYOUTS["signup"])
 
        def submit():

            """Validate the form and create the account."""

            ok, message = auth.register(

                {name: getter() for name, getter in get.items()})

            if ok:

                messagebox.showinfo("Sign Up", message, parent=window)

                window.destroy()

            else:

                messagebox.showwarning("Sign Up", message, parent=window)
 
        ttk.Button(window, text="Create Account", command=submit).pack(

            pady=8)
 
 
class Dashboard:

    """Base window shared by the client and expert dashboards."""
 
    def __init__(self, app, user, title):

        """Create the window, incident table and button bar."""

        self.app = app

        self.user = user

        self.window = tk.Toplevel(app.root)

        self.window.title(f"{title} - {user['forename']} {user['surname']}")

        self.window.protocol("WM_DELETE_WINDOW", self.logout)

        self.tree = make_tree(self.window)

        self.bar = ttk.Frame(self.window)

        self.bar.pack(pady=6)
 
    def button(self, text, command):

        """Add a button to the bottom bar."""

        ttk.Button(self.bar, text=text, command=command).pack(

            side="left", padx=4)
 
    def logout(self):

        """Close the dashboard and return to the login screen."""

        self.window.destroy()

        self.app.show_login()
 
    def selected(self):

        """Return the highlighted incident, or None if none is selected."""

        selection = self.tree.selection()

        if not selection:

            messagebox.showinfo(

                "Select", "Please select an incident first.",

                parent=self.window)

            return None

        for incident in db.load("incidents"):

            if incident["id"] == selection[0]:

                return incident

        return None
 
 
class ClientDashboard(Dashboard):

    """Dashboard for clients: report incidents and read finished reports."""
 
    def __init__(self, app, user):

        """Build the filter, buttons and the first table of incidents."""

        super().__init__(app, user, "Client Dashboard")

        self.filter = ttk.Combobox(

            self.bar, values=["All", "Upcoming (open)", "Resolved"],

            state="readonly", width=16)

        self.filter.current(0)

        self.filter.pack(side="left", padx=4)

        self.filter.bind("<<ComboboxSelected>>", lambda event: self.refresh())

        self.button("New Incident", self.new_incident)

        self.button("View Report", self.view_report)

        self.button("Logout", self.logout)

        self.refresh()
 
    def refresh(self):

        """Show this client's incidents, filtered and sorted by severity."""

        mine = [inc for inc in db.load("incidents")

                if inc["client_id"] == self.user["id"]]

        choice = self.filter.get()

        if choice.startswith("Upcoming"):

            mine = [inc for inc in mine if inc["status"] != "Resolved"]

        elif choice == "Resolved":

            mine = [inc for inc in mine if inc["status"] == "Resolved"]

        fill_tree(self.tree, algo.sort_by_severity(mine))
 
    def new_incident(self):

        """Open the incident form and save the incident when submitted."""

        window = tk.Toplevel(self.window)

        window.title("New Incident Report")

        frame = ttk.Frame(window)

        frame.pack(padx=12, pady=12)

        get = build_form(frame, LAYOUTS["incident"])
 
        def submit():

            """Validate the form (including the date) and save it."""

            values = {name: getter() for name, getter in get.items()}

            if not all(values.values()):

                messagebox.showwarning(

                    "Missing", "All fields are required.", parent=window)

                return

            error = db.validate_incident_date(values["incident_date"])

            if error:

                messagebox.showwarning("Date", error, parent=window)

                return

            incident = db.add_incident(self.user, values)

            messagebox.showinfo(

                "Submitted", f"Incident {incident['id']} reported.",

                parent=window)

            window.destroy()

            self.refresh()
 
        ttk.Button(window, text="Submit", command=submit).pack(pady=8)
 
    def view_report(self):

        """Show the report for the selected incident, if one exists."""

        incident = self.selected()

        if not incident:

            return

        report = db.get_report(incident["id"])

        if not report:

            messagebox.showinfo(

                "Not processed",

                f"Status: {incident['status']}. No report available yet.",

                parent=self.window)

            return

        text_window(

            self.window, f"Report {incident['id']}",

            f"Investigator: {report['expert']}\nDate: {report['date']}\n\n"

            f"FINDINGS\n{report['findings']}\n\n"

            f"RECOMMENDATIONS\n{report['recommendations']}")
 
 
class ExpertDashboard(Dashboard):

    """Dashboard for experts: search incidents, accept cases, write reports."""
 
    def __init__(self, app, user):

        """Build the search bar, buttons and the first table of incidents."""

        super().__init__(app, user, "Expert Dashboard")

        top = ttk.Frame(self.window)

        top.pack(fill="x", padx=8, pady=6, before=self.tree)

        ttk.Label(top, text="Search:").pack(side="left")

        self.query = tk.StringVar()

        entry = ttk.Entry(top, textvariable=self.query, width=40)

        entry.pack(side="left", padx=6)

        entry.bind("<Return>", lambda event: self.refresh())

        ttk.Button(top, text="Go", command=self.refresh).pack(side="left")

        self.button("Accept Case", self.accept)

        self.button("Write Report", self.write_report)

        self.button("Logout", self.logout)

        self.refresh()
 
    def refresh(self):

        """Search all incidents and show the results sorted by severity."""

        index = algo.SearchIndex(db.load("incidents"))

        results = index.search(self.query.get())

        fill_tree(self.tree, algo.sort_by_severity(results))
 
    def accept(self):

        """Assign the selected Pending incident to this expert."""

        incident = self.selected()

        if not incident:

            return

        if incident["status"] != "Pending":

            messagebox.showinfo(

                "Accept", "Only pending incidents can be accepted.",

                parent=self.window)

            return

        incidents = db.load("incidents")

        for item in incidents:

            if item["id"] == incident["id"]:

                item["status"] = "In Progress"

                item["assigned_to"] = (

                    f"{self.user['forename']} {self.user['surname']}")

        db.save("incidents", incidents)

        self.refresh()
 
    def write_report(self):

        """Open the report form for the selected incident."""

        incident = self.selected()

        if not incident:

            return

        if incident["status"] == "Resolved":

            messagebox.showinfo(

                "Done", "A report already exists for this incident.",

                parent=self.window)

            return

        window = tk.Toplevel(self.window)

        window.title(f"Report for {incident['id']}")

        ttk.Label(

            window,

            text=(f"{incident['title']} ({incident['severity']}) - "

                  f"{incident['organisation']}")).pack(pady=6)

        ttk.Label(window, text="Findings").pack()

        findings = tk.Text(window, width=60, height=8)

        findings.pack(padx=10)

        ttk.Label(window, text="Recommendations").pack()

        recommendations = tk.Text(window, width=60, height=5)

        recommendations.pack(padx=10)
 
        def submit():

            """Save the report and resolve the incident."""

            found = read_text(findings)

            advice = read_text(recommendations)

            if not found or not advice:

                messagebox.showwarning(

                    "Missing", "Both sections are required.", parent=window)

                return

            expert = f"{self.user['forename']} {self.user['surname']}"

            db.add_report(incident["id"], expert, found, advice)

            window.destroy()

            self.refresh()
 
        ttk.Button(window, text="Submit Report", command=submit).pack(

            pady=8)
 