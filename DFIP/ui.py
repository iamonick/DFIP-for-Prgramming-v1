"""Tkinter windows. Form layouts are loaded from data/layouts.json."""
import json
import os
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

import algorithms as algo
import auth
import database as db

with open(os.path.join(db.DATA_DIR, "layouts.json"), encoding="utf-8") as _f:
    LAYOUTS = json.load(_f)

MAX_TRIES = 3
COLUMNS = ("id", "title", "organisation", "severity", "status", "created")


def build_form(parent, fields):
    """Build labelled inputs from a JSON field list; return {name: getter}."""
    getters = {}
    for r, f in enumerate(fields):
        ttk.Label(parent, text=f["label"]).grid(row=r, column=0, sticky="ne", padx=8, pady=4)
        if f.get("options"):
            w = ttk.Combobox(parent, values=f["options"], state="readonly", width=28)
            w.current(0)
            getters[f["name"]] = w.get
        elif f.get("multiline"):
            w = tk.Text(parent, width=30, height=6)
            getters[f["name"]] = lambda w=w: w.get("1.0", "end").strip()
        else:
            secret = f.get("secret", False)
            w = ttk.Entry(parent, width=30, show="*" if secret else "")
            getters[f["name"]] = (lambda w=w: w.get()) if secret else (lambda w=w: w.get().strip())
        w.grid(row=r, column=1, padx=8, pady=4)
    return getters


def make_tree(parent):
    tree = ttk.Treeview(parent, columns=COLUMNS, show="headings", height=12)
    for c in COLUMNS:
        tree.heading(c, text=c.title())
        tree.column(c, width=150 if c == "title" else 100)
    tree.pack(fill="both", expand=True, padx=8, pady=8)
    return tree


def fill_tree(tree, incidents):
    tree.delete(*tree.get_children())
    for i in incidents:
        tree.insert("", "end", iid=i["id"], values=[i.get(c, "") for c in COLUMNS])


def text_window(parent, title, body):
    w = tk.Toplevel(parent)
    w.title(title)
    t = tk.Text(w, width=70, height=18, wrap="word")
    t.insert("1.0", body)
    t.config(state="disabled")
    t.pack(padx=10, pady=10)


class App:
    def __init__(self):
        db.init()
        self.root = tk.Tk()
        self.root.title("GCSec - Digital Forensic Investigation Portal")
        self.tries = 0
        self.show_login()

    def run(self):
        self.root.mainloop()

    # ---------- login ----------
    def show_login(self):
        for w in self.root.winfo_children():
            w.destroy()
        self.root.deiconify()
        self.tries = 0
        ttk.Label(self.root, text="DFIP Login", font=("Segoe UI", 16, "bold")).pack(pady=10)
        frame = ttk.Frame(self.root)
        frame.pack(padx=10)
        self.login_get = build_form(frame, LAYOUTS["login"])
        row = ttk.Frame(self.root)
        row.pack(pady=12)
        ttk.Button(row, text="Login", command=self.do_login).grid(row=0, column=0, padx=6)
        ttk.Button(row, text="Sign Up", command=self.show_signup).grid(row=0, column=1, padx=6)

    def fail(self, what="Incorrect details"):
        self.tries += 1
        left = MAX_TRIES - self.tries
        if left <= 0:
            messagebox.showerror("Locked", "Too many failed attempts. The form will now close.")
            self.root.destroy()
            return False
        messagebox.showwarning("Login failed", f"{what}. {left} attempt(s) left.")
        return True

    def do_login(self):
        v = {k: g() for k, g in self.login_get.items()}
        if not all(v.values()):
            messagebox.showwarning("Missing", "Please fill in every field.")
            return
        user = auth.find_user(v["forename"], v["surname"], v["email"])
        if not (user and auth.verify_password(user, v["password"])):
            self.fail()
            return
        if user["role"] == "expert":
            self.expert_verify(user)
        else:
            self.root.withdraw()
            ClientDashboard(self, user)

    def expert_verify(self, user):
        code = auth.new_expert_code()
        # Simulated delivery of the one-time code (real system: email/SMS/authenticator)
        messagebox.showinfo("Expert verification", f"Your one-time code is: {code}\n(simulated delivery)")
        win = tk.Toplevel(self.root)
        win.title("Expert verification")
        win.grab_set()
        frame = ttk.Frame(win)
        frame.pack(padx=12, pady=12)
        get = build_form(frame, [{"name": "code", "label": "Extra code"},
                                 {"name": "password", "label": "Re-enter password", "secret": True}])
        state = {"n": 0}

        def submit():
            if get["code"]() == code and auth.verify_password(user, get["password"]()):
                win.destroy()
                self.root.withdraw()
                ExpertDashboard(self, user)
                return
            state["n"] += 1
            if state["n"] >= MAX_TRIES:
                messagebox.showerror("Locked", "Verification failed 3 times.", parent=win)
                win.destroy()
                self.root.destroy()
            else:
                messagebox.showwarning("Failed", f"Incorrect. {MAX_TRIES - state['n']} attempt(s) left.", parent=win)

        ttk.Button(win, text="Verify", command=submit).pack(pady=8)

    # ---------- sign up ----------
    def show_signup(self):
        win = tk.Toplevel(self.root)
        win.title("Sign Up")
        frame = ttk.Frame(win)
        frame.pack(padx=12, pady=12)
        get = build_form(frame, LAYOUTS["signup"])

        def submit():
            ok, msg = auth.register({k: g() for k, g in get.items()})
            (messagebox.showinfo if ok else messagebox.showwarning)("Sign Up", msg, parent=win)
            if ok:
                win.destroy()

        ttk.Button(win, text="Create Account", command=submit).pack(pady=8)


class Dashboard:
    def __init__(self, app, user, title):
        self.app, self.user = app, user
        self.win = tk.Toplevel(app.root)
        self.win.title(f"{title} - {user['forename']} {user['surname']}")
        self.win.protocol("WM_DELETE_WINDOW", self.logout)
        self.tree = make_tree(self.win)
        self.bar = ttk.Frame(self.win)
        self.bar.pack(pady=6)

    def button(self, text, cmd):
        ttk.Button(self.bar, text=text, command=cmd).pack(side="left", padx=4)

    def logout(self):
        self.win.destroy()
        self.app.show_login()

    def selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Select", "Please select an incident first.", parent=self.win)
            return None
        return next(i for i in db.load("incidents") if i["id"] == sel[0])


class ClientDashboard(Dashboard):
    def __init__(self, app, user):
        super().__init__(app, user, "Client Dashboard")
        self.filter = ttk.Combobox(self.bar, values=["All", "Upcoming (open)", "Resolved"],
                                   state="readonly", width=16)
        self.filter.current(0)
        self.filter.pack(side="left", padx=4)
        self.filter.bind("<<ComboboxSelected>>", lambda e: self.refresh())
        self.button("New Incident", self.new_incident)
        self.button("View Report", self.view_report)
        self.button("Logout", self.logout)
        self.refresh()

    def refresh(self):
        mine = [i for i in db.load("incidents") if i["client_id"] == self.user["id"]]
        f = self.filter.get()
        if f.startswith("Upcoming"):
            mine = [i for i in mine if i["status"] != "Resolved"]
        elif f == "Resolved":
            mine = [i for i in mine if i["status"] == "Resolved"]
        fill_tree(self.tree, algo.sort_by_severity(mine))

    def new_incident(self):
        win = tk.Toplevel(self.win)
        win.title("New Incident Report")
        frame = ttk.Frame(win)
        frame.pack(padx=12, pady=12)
        get = build_form(frame, LAYOUTS["incident"])

        def submit():
            v = {k: g() for k, g in get.items()}
            if not all(v.values()):
                return messagebox.showwarning("Missing", "All fields are required.", parent=win)
            try:
                datetime.strptime(v["incident_date"], "%Y-%m-%d")
            except ValueError:
                return messagebox.showwarning("Date", "Use the format YYYY-MM-DD.", parent=win)
            inc = db.add_incident(self.user, v)
            messagebox.showinfo("Submitted", f"Incident {inc['id']} reported.", parent=win)
            win.destroy()
            self.refresh()

        ttk.Button(win, text="Submit", command=submit).pack(pady=8)

    def view_report(self):
        inc = self.selected()
        if not inc:
            return
        rep = db.get_report(inc["id"])
        if not rep:
            return messagebox.showinfo("Not processed",
                                       f"Status: {inc['status']}. No report available yet.", parent=self.win)
        text_window(self.win, f"Report {inc['id']}",
                    f"Investigator: {rep['expert']}\nDate: {rep['date']}\n\n"
                    f"FINDINGS\n{rep['findings']}\n\nRECOMMENDATIONS\n{rep['recommendations']}")


class ExpertDashboard(Dashboard):
    def __init__(self, app, user):
        super().__init__(app, user, "Expert Dashboard")
        top = ttk.Frame(self.win)
        top.pack(fill="x", padx=8, pady=6, before=self.tree)
        ttk.Label(top, text="Search:").pack(side="left")
        self.query = tk.StringVar()
        entry = ttk.Entry(top, textvariable=self.query, width=40)
        entry.pack(side="left", padx=6)
        entry.bind("<Return>", lambda e: self.refresh())
        ttk.Button(top, text="Go", command=self.refresh).pack(side="left")
        self.button("Accept Case", self.accept)
        self.button("Write Report", self.write_report)
        self.button("Logout", self.logout)
        self.refresh()

    def refresh(self):
        index = algo.SearchIndex(db.load("incidents"))   # hash index + bisect prefix search
        fill_tree(self.tree, algo.sort_by_severity(index.search(self.query.get())))

    def accept(self):
        inc = self.selected()
        if not inc:
            return
        if inc["status"] != "Pending":
            return messagebox.showinfo("Accept", "Only pending incidents can be accepted.", parent=self.win)
        incidents = db.load("incidents")
        for i in incidents:
            if i["id"] == inc["id"]:
                i["status"], i["assigned_to"] = "In Progress", f"{self.user['forename']} {self.user['surname']}"
        db.save("incidents", incidents)
        self.refresh()

    def write_report(self):
        inc = self.selected()
        if not inc:
            return
        if inc["status"] == "Resolved":
            return messagebox.showinfo("Done", "A report already exists for this incident.", parent=self.win)
        win = tk.Toplevel(self.win)
        win.title(f"Report for {inc['id']}")
        ttk.Label(win, text=f"{inc['title']} ({inc['severity']}) - {inc['organisation']}").pack(pady=6)
        ttk.Label(win, text="Findings").pack()
        findings = tk.Text(win, width=60, height=8)
        findings.pack(padx=10)
        ttk.Label(win, text="Recommendations").pack()
        recs = tk.Text(win, width=60, height=5)
        recs.pack(padx=10)

        def submit():
            f, r = findings.get("1.0", "end").strip(), recs.get("1.0", "end").strip()
            if not f or not r:
                return messagebox.showwarning("Missing", "Both sections are required.", parent=win)
            db.add_report(inc["id"], f"{self.user['forename']} {self.user['surname']}", f, r)
            win.destroy()
            self.refresh()

        ttk.Button(win, text="Submit Report", command=submit).pack(pady=8)