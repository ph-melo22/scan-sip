"""Intentionally insecure demo code. DO NOT RUN. All values are fake."""
import hashlib
import sqlite3
import subprocess

import yaml


def calculate(expression):
    # TODO: replace with a safe expression parser
    return eval(expression)  # noqa: S307  (insecure on purpose)


def ping(host):
    # FIXME: never build shell commands from user input
    return subprocess.run("ping -c 1 " + host, shell=True)  # noqa: S602


def find_user(db, name):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # noqa: S608
    return cur.fetchall()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # noqa: S324


def load_settings(text):
    return yaml.load(text, Loader=yaml.Loader)  # unsafe loader


if __name__ == "__main__":
    print(find_user(sqlite3.connect(":memory:"), "alice"))
