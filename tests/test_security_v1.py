from mfa_helper import finish_login
"""Regression checks for ATTACK_GUIDE.md categories A through G."""
import gc
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from app import app, db
from init_db import init_db


class SecurityV1(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(gc.collect)
        path = init_db(Path(tmp.name) / "shop.db")
        config = patch.dict(app.config, TESTING=True, DATABASE_PATH=path, SECRET_KEY="test-only")
        config.start()
        self.addCleanup(config.stop)
        self.client = app.test_client()

    def identity(self, uid=None):
        with self.client.session_transaction() as state:
            state.clear()
            state["csrf_token"] = "token"
            if uid:
                state["user_id"] = uid

    def post(self, path, **kwargs):
        return self.client.post(path, headers={"X-CSRFToken": "token"}, **kwargs)

    def test_a_queries(self):
        self.identity()
        self.post("/login/debug", data={"username": "O'Neil", "password": "wrong"})
        with self.client.session_transaction() as state:
            self.assertNotIn("user_id", state)
        get = self.client.get
        self.assertEqual(get("/api/products/search", query_string={"q": "O'Neil"}).json, [])
        self.assertEqual(len(get("/api/products/search?q=Laptop").json), 1)
        self.assertEqual(get("/api/products/search?sort=unknown").status_code, 400)
        for key in ("min_price", "max_price", "order_by"):
            self.assertEqual(get("/api/products/filter", query_string={key: "invalid"}).status_code, 400)
        rows = get("/api/products/filter?max_price=100&order_by=price").json
        self.assertEqual([row["price"] for row in rows], [15, 89, 89.99])
        self.identity(2)
        self.assertEqual(get("/api/admin/users/search", query_string={"q": "O'Neil"}).json, [])

    def test_b_escape(self):
        self.identity(2)
        marker = '<em>sample</em>'
        with closing(db()) as conn, conn:
            conn.execute("UPDATE users SET username=? WHERE id=1", (marker,))
            conn.execute("INSERT INTO reviews(product_id,user_id,body,created_at) VALUES(1,2,?,?)", (marker, "today"))
        for path in ("/products", "/api/search/preview", "/product/1", "/admin/users"):
            body = self.client.get(path, query_string={"q": marker}).text
            self.assertNotIn(marker, body)
            self.assertIn("&lt;em&gt;sample&lt;/em&gt;", body)

    def test_c_tokens(self):
        self.identity(1)
        for path in ("/api/cart/add", "/api/cart/update", "/api/cart/set-quantity",
                     "/api/profile/update", "/api/orders/1/cancel", "/api/admin/grant-admin"):
            self.assertEqual(self.client.post(path).status_code, 400)
            self.assertEqual(self.client.post(path, data={"csrf_token": "wrong"}).status_code, 400)
        self.assertEqual(self.post("/api/cart/add", json={"product_id": 1}).json["cart"], {"1": 1})
        self.assertEqual(self.client.post("/api/profile/update", data={
            "username": "changed", "email": "changed@example.test", "csrf_token": "token"
        }).status_code, 200)

    def test_d_ownership(self):
        with closing(db()) as conn, conn:
            conn.execute("INSERT INTO orders(user_id,total_amount,status,created_at) VALUES(1,10,'paid','today')")
        for uid, expected in ((None, 401), (2, 404), (1, 200)):
            self.identity(uid)
            for path in ("/api/users/1/profile", "/api/orders/1"):
                self.assertEqual(self.client.get(path).status_code, expected)
            self.assertEqual(self.post("/api/orders/1/cancel").status_code, expected)
            with closing(db()) as conn, conn:
                self.assertEqual(conn.execute("SELECT store_credit FROM users WHERE id=1").fetchone()[0],
                                 510 if uid == 1 else 500)
        self.assertEqual(self.post("/api/orders/1/cancel").status_code, 409)

    def test_e_credentials(self):
        self.identity()
        self.assertEqual(self.post("/login/quick", data={"username": "alice"}).status_code, 401)
        for name in ("alice", "absent"):
            response = self.post("/api/login", json={"username": name, "password": "wrong"})
            self.assertEqual((response.status_code, response.json), (401, {"error": "Invalid credentials"}))
        credentials = {"username": "alice", "password": "alice-demo-pass"}
        for path, key in (("/api/login", "json"), ("/login/quick", "data"), ("/login/debug", "data")):
            self.identity()
            self.assertIn(self.post(path, **{key: credentials}).status_code, (202, 302))
            finish_login(self.client)
            with self.client.session_transaction() as state:
                self.assertEqual(state["user_id"], 1)
                self.assertNotEqual(state["csrf_token"], "token")
        with closing(db()) as conn, conn:
            conn.execute("UPDATE users SET is_verified=0 WHERE id=1")
        self.identity()
        self.assertEqual(self.post("/api/login", json=credentials).status_code, 401)

    def test_f_roles(self):
        for uid, expected in ((None, 401), (1, 403), (2, 200)):
            self.identity(uid)
            if uid == 1:
                self.assertEqual(self.post("/profile", data={
                    "username": "alice", "email": "alice@example.test", "role": "admin"
                }).status_code, 302)
            for name in ("orders", "users?role=admin", "users/search", "products", "coupons"):
                self.assertEqual(self.client.get("/api/admin/" + name).status_code, expected)
            if uid != 2:
                for name in ("products", "coupons"):
                    self.assertEqual(self.post("/api/admin/" + name).status_code, expected)
            self.assertEqual(self.post("/api/admin/grant-admin", json={"user_id": 1}).status_code, expected)
            with closing(db()) as conn, conn:
                self.assertEqual(conn.execute("SELECT role FROM users WHERE id=1").fetchone()[0],
                                 "admin" if uid == 2 else "user")

    def test_g_logout(self):
        self.identity(1)
        self.assertEqual(self.client.get("/api/debug/session").status_code, 404)
        with self.client.session_transaction() as state:
            state.update(cart={"1": 2}, pending=True)
        self.assertEqual(self.post("/logout").status_code, 302)
        with self.client.session_transaction() as state:
            self.assertFalse(set(state) - {"_flashes"})
        self.assertEqual(self.post("/api/cart/add").status_code, 400)
