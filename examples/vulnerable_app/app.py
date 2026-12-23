import sqlite3, subprocess

def get_user(uid):
    # SQL built by string concatenation
    return sqlite3.connect("db").execute("SELECT * FROM users WHERE id=" + uid)

def ping(host):
    # command injection via shell=True
    subprocess.call("ping -c1 " + host, shell=True)

def delete_account(request, uid):
    # no authorization check before a destructive action
    db_delete(uid)
