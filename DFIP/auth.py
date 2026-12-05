"""Authentication: salted PBKDF2 hashing, registration, expert one-time codes."""
import hashlib
import hmac
import re
import secrets
import uuid

import database as db

ITERATIONS = 200_000


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
    return salt, digest.hex()


def verify_password(user, password):
    _, digest = hash_password(password, user["salt"])
    return hmac.compare_digest(digest, user["hash"])


def make_user(forename, surname, email, telephone, organisation, password, role="client"):
    salt, digest = hash_password(password)
    return {"id": uuid.uuid4().hex[:8], "forename": forename, "surname": surname,
            "email": email.lower(), "telephone": telephone, "organisation": organisation,
            "role": role, "salt": salt, "hash": digest}


def register(v):
    """Validate and store a new client account. Returns (ok, message)."""
    if any(not str(x).strip() for x in v.values()):
        return False, "All fields are required."
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v["email"]):
        return False, "Invalid email address."
    if not re.fullmatch(r"\+?\d{10,15}", v["telephone"].replace(" ", "")):
        return False, "Telephone must be 10-15 digits."
    if len(v["password"]) < 8:
        return False, "Password must be at least 8 characters."
    users = db.load("users")
    if any(u["email"] == v["email"].lower() for u in users):
        return False, "An account with that email already exists."
    users.append(make_user(v["forename"], v["surname"], v["email"], v["telephone"],
                           v["organisation"], v["password"]))
    db.save("users", users)
    return True, "Account created. You can now log in."


def find_user(forename, surname, email):
    for u in db.load("users"):
        if (u["email"] == email.lower() and u["forename"].lower() == forename.lower()
                and u["surname"].lower() == surname.lower()):
            return u
    return None


def new_expert_code():
    return f"{secrets.randbelow(10**6):06d}"