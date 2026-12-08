"""Authentication module for the DFIP.

Handles salted password hashing and verification, validation and
registration of new client accounts, user lookup for login, and the
one-time code used when an expert logs in.
"""
import hashlib
import hmac
import re
import secrets
import uuid

import database as db

ITERATIONS = 200_000

# A name is one or more words made only of letters (any language). Words may
# be joined by a single space, hyphen or apostrophe, e.g. "Mary-Jane" or
# "O'Brien". Digits, underscores and other symbols are not allowed.
NAME_PATTERN = re.compile(r"[^\W\d_]+(?:[ '\-][^\W\d_]+)*")


def hash_password(password, salt=None):
    """Hash a password with PBKDF2-SHA256.

    A new random salt is generated when none is given. Returns a tuple of
    (salt, hash), both as hexadecimal strings.
    """
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), ITERATIONS)
    return salt, digest.hex()


def verify_password(user, password):
    """Return True if ``password`` matches the hash stored for ``user``."""
    _, digest = hash_password(password, user["salt"])
    return hmac.compare_digest(digest, user["hash"])


def make_user(forename, surname, email, telephone, organisation,
              password, role="client"):
    """Build a user dictionary with a hashed password (no plain text)."""
    salt, digest = hash_password(password)
    return {
        "id": uuid.uuid4().hex[:8],
        "forename": forename,
        "surname": surname,
        "email": email.lower(),
        "telephone": telephone,
        "organisation": organisation,
        "role": role,
        "salt": salt,
        "hash": digest,
    }


def is_valid_name(name):
    """Return True if ``name`` contains only letters.

    Spaces, hyphens and apostrophes are allowed between letters. Any
    number or other symbol makes the name invalid.
    """
    return NAME_PATTERN.fullmatch(name.strip()) is not None


def register(values):
    """Validate the sign-up form and store a new client account.

    ``values`` maps each sign-up field name to the text entered. Returns
    a tuple (success, message) that the interface shows to the user.
    """
    if any(not str(value).strip() for value in values.values()):
        return False, "All fields are required."
    if not is_valid_name(values["forename"]):
        return False, ("Forename can only contain letters, spaces, "
                       "hyphens and apostrophes (no numbers).")
    if not is_valid_name(values["surname"]):
        return False, ("Surname can only contain letters, spaces, "
                       "hyphens and apostrophes (no numbers).")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", values["email"]):
        return False, "Invalid email address."
    if not re.fullmatch(r"\+?\d{10,15}", values["telephone"].replace(" ", "")):
        return False, "Telephone must be 10-15 digits."
    if len(values["password"]) < 8:
        return False, "Password must be at least 8 characters."
    users = db.load("users")
    if any(user["email"] == values["email"].lower() for user in users):
        return False, "An account with that email already exists."
    users.append(make_user(
        values["forename"], values["surname"], values["email"],
        values["telephone"], values["organisation"], values["password"]))
    db.save("users", users)
    return True, "Account created. You can now log in."


def find_user(forename, surname, email):
    """Return the user matching all three details, or None.

    Names are compared ignoring case. The email is stored in lower case.
    """
    for user in db.load("users"):
        if (user["email"] == email.lower()
                and user["forename"].lower() == forename.lower()
                and user["surname"].lower() == surname.lower()):
            return user
    return None


def new_expert_code():
    """Return a random six-digit one-time code as a string."""
    return f"{secrets.randbelow(10 ** 6):06d}"
