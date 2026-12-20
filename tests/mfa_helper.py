from contextlib import closing

from app import db


def finish_login(client):
    with client.session_transaction() as state:
        assert "user_id" not in state
        nonce, token = state["pending"], state["csrf_token"]
    with closing(db()) as conn:
        code = conn.execute("SELECT code FROM challenges WHERE nonce=?", (nonce,)).fetchone()[0]
    return client.post("/verify-2fa", data={"csrf_token": token, "code": code}, follow_redirects=True)
