"""Local H-P route and transaction regressions."""
import gc
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from app import app, db
from init_db import init_db


class RemediationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(gc.collect)  # Release SQLite references from init_db on Windows.
        self.sender = Mock()
        cfg = patch.dict(app.config, TESTING=True, SECRET_KEY="fixture",
                         DATABASE_PATH=init_db(Path(tmp.name) / "shop.db"),
                         CODE_SENDER=self.sender)
        cfg.start()
        self.addCleanup(cfg.stop)
        self.client = app.test_client()
        self.identity()

    def identity(self, uid=None):
        with self.client.session_transaction() as state:
            state.clear()
            state["csrf_token"] = "start"
            if uid:
                state["user_id"] = uid

    def post(self, path, body=None, **kwargs):
        with self.client.session_transaction() as state:
            token = state["csrf_token"]
        return self.client.post(path, json=body, headers={"X-CSRFToken": token}, **kwargs)

    def sql(self, query, params=()):
        with closing(db()) as conn, conn:
            row = conn.execute(query, params).fetchone()
            return tuple(row) if row else None

    def begin(self):
        result = self.post("/api/login", dict(username="alice", password="alice-demo-pass"))
        self.assertEqual(result.status_code, 202)
        address, code = self.sender.call_args.args
        self.assertEqual(address, "alice@example.test")
        with self.client.session_transaction() as state:
            self.assertNotIn("user_id", state)
            self.assertNotIn("code", state)
        return code

    def test_h_shared_login_limits(self):
        for path in ("/api/login", "/login/debug", "/login/quick", "/login", "/api/login"):
            self.assertIn(self.post(path, dict(username="alice", password="wrong")).status_code, (200, 401))
        self.assertEqual(self.post("/api/login", dict(username="alice", password="alice-demo-pass"),
                                   environ_overrides={"REMOTE_ADDR": "192.0.2.5"}).status_code, 429)
        self.assertFalse(self.sender.called)
        self.sql("INSERT INTO attempts SELECT kind,subject,stamp FROM attempts WHERE kind='login-ip'")
        self.sql("INSERT INTO attempts SELECT kind,subject,stamp FROM attempts WHERE kind='login-ip'")
        self.assertEqual(self.post("/login/quick", dict(username="bob")).status_code, 429)

    def test_h_activation(self):
        self.post("/register", data=dict(username="testuser", password="password123", email="test@example.test"))
        email, code = self.sender.call_args.args
        for path in ("/api/verify", "/verify", "/api/verify", "/verify", "/api/verify"):
            self.assertEqual(self.post(path, dict(email=email, code="wrong")).status_code, 400)
        self.assertEqual(self.post("/api/verify", dict(email=email, code=code)).status_code, 429)
        self.assertEqual(self.sql("SELECT is_verified FROM users WHERE email=?", (email,)), (0,))

    def test_i_destinations(self):
        for path, key in (("/redirect", "url"), ("/register/complete", "return_to")):
            for bad in ("https://example.invalid", "//example.invalid", "/%2fexample.invalid", "/\texample"):
                self.assertEqual(self.client.get(path, query_string={key: bad}).location, "/")
            self.assertEqual(self.client.get(path, query_string={key: "/cart"}).location, "/cart")
        for path, target, expected in (("/login", "//example.invalid", "/"), ("/login/debug", "/cart", "/cart")):
            self.post(path, data=dict(username="alice", password="alice-demo-pass", redirect_url=target))
            response = self.post("/verify-2fa", data=dict(code=self.sender.call_args.args[1]))
            self.assertEqual(response.location, expected)

    def test_j_credit(self):
        body = dict(user_id=1, amount=5)
        for uid, status in ((None, 401), (1, 403), (2, 200)):
            self.identity(uid)
            self.assertEqual(self.post("/api/apply-store-credit", body).status_code, status)
        for amount in (-1, "NaN", "Infinity", 1000001):
            self.assertEqual(self.post("/api/apply-store-credit", dict(body, amount=amount)).status_code, 400)
        self.assertEqual(self.sql("SELECT store_credit FROM users WHERE id=1"), (505,))

    def test_j_profile_email_and_coupon(self):
        self.identity(1)
        email = "changed@example.test"
        response = self.post("/api/profile/update", dict(username="alice", email=email,
                                                        role="admin", store_credit=800))
        self.assertTrue(response.json["verification_required"])
        self.assertEqual(self.sql("SELECT role,store_credit,is_verified FROM users WHERE id=1"), ("user", 500, 0))
        self.assertEqual(self.client.get("/api/orders/latest").status_code, 401)
        self.client.get("/login")
        body = dict(email=email, code=self.sender.call_args.args[1])
        self.assertEqual(self.post("/api/verify", body).status_code, 200)
        self.assertEqual(self.post("/api/verify", body).status_code, 400)
        self.assertEqual(self.sql("SELECT verification_code FROM users WHERE id=1"), (None,))

    def test_n_admin_inputs(self):
        self.identity(2)
        for price, stock in (("NaN", 1), (1, 0.5), (1, -1)):
            self.assertEqual(self.post("/api/admin/products", dict(name="Lamp", price=price, stock=stock)).status_code, 400)
        for discount in (0, 101, 3.2):
            self.assertEqual(self.post("/api/admin/coupons", dict(code="TEST", discount=discount)).status_code, 400)
        self.assertEqual(self.post("/api/admin/coupons", dict(code="TEST", discount=20)).status_code, 200)
        self.assertEqual(self.post("/api/admin/products", dict(name="Lamp", price=10, stock=0)).status_code, 200)
        self.assertEqual(self.client.get("/product/" + "9"*50).status_code, 404)
        result = self.post("/api/cart/add", data="{", content_type="application/json")
        self.assertEqual(result.status_code, 400)

    def test_k_error_redaction(self):
        with patch.dict(app.config, PROPAGATE_EXCEPTIONS=False), patch.object(app, "log_exception"), patch(
                "app.product_results", side_effect=RuntimeError("private detail")):
            response = self.client.get("/api/products/search")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json, {"error": "Internal server error"})

    def test_k_controls(self):
        self.assertFalse(app.debug)
        for path in ("config", "env", "db", "session"):
            self.assertEqual(self.client.get("/api/debug/" + path).status_code, 404)
        for path in ("/api/products/search", "/api/debug/env", "/login"):
            headers = self.client.get(path, headers={"Origin": "https://example.invalid"}).headers
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertNotIn("Access-Control-Allow-Origin", headers)
        for path in ("api/verify", "api/checkout", "api/apply-store-credit", "api/apply-coupon",
                     "api/order/confirm", "verify-2fa"):
            self.assertEqual(self.client.post("/" + path).status_code, 400)

    def test_l_m_checkout(self):
        self.identity(3)
        self.post("/api/cart/add", dict(product_id=4))
        for code in ("SINGLE50", "WELCOME20", "unknown"):
            preview = self.post("/api/apply-coupon", dict(code=code))
            self.assertEqual(preview.json, {"error": "Coupon unavailable"})
            self.assertEqual(self.post("/api/checkout", dict(coupon=code)).status_code, 400)
        self.assertEqual(self.sql("SELECT count(*) FROM orders"), (0,))
        preview = self.post("/api/apply-coupon", dict(code="WELCOME10"))
        self.assertEqual(set(preview.json), {"code", "discount_percent", "valid"})
        body = dict(coupon="WELCOME10", total=1, discount=100, price_4=0, user_id=1)
        self.assertEqual(self.post("/api/checkout", body).json["total"], 13.5)
        self.post("/api/cart/add", dict(product_id=4))
        self.assertEqual(self.post("/api/checkout", body).status_code, 400)
        self.assertEqual(self.sql("SELECT user_id,unit_price FROM orders JOIN order_items ON orders.id=order_id"), (3, 15))
        self.assertEqual(self.sql("SELECT store_credit FROM users WHERE id=3"), (486.5,))
        self.assertEqual(self.sql("SELECT stock FROM products WHERE id=4"), (99,))

    def test_m_transaction_failure(self):
        self.identity(1)
        self.post("/api/cart/add", dict(product_id=2))
        self.assertEqual(self.post("/api/checkout", dict(total=1, coupon="WELCOME10")).status_code, 400)
        self.sql("UPDATE products SET stock=0 WHERE id=2")
        self.assertEqual(self.post("/api/checkout", dict(coupon="WELCOME10")).status_code, 400)
        self.assertEqual(self.sql("SELECT usage_count FROM coupons WHERE code='WELCOME10'"), (0,))
        self.assertEqual(self.sql("SELECT count(*) FROM orders"), (0,))

    def test_j_n_cart(self):
        self.post("/api/cart/add", dict(product_id=1))
        for value in (-1, 0, 11, 1.5, True, "1.0", "1e2", None, [], {}, 10**30):
            for path in ("add", "set-quantity"):
                result = self.post("/api/cart/" + path, dict(product_id=1, quantity=value))
                self.assertEqual(result.status_code, 400)
        for body in ([], {"product_id": 1}, {"product_id": 10**40, "quantity": 1}):
            self.assertEqual(self.post("/api/cart/set-quantity", body).status_code, 400)
        self.assertEqual(self.post("/api/cart/update", dict(qty_1=2, qty_4=-5)).status_code, 400)
        with self.client.session_transaction() as state:
            self.assertEqual(state["cart"], {"1": 1})
        self.assertEqual(self.post("/api/cart/set-quantity", dict(product_id="1", quantity="10")).json["quantity"], 10)
        self.assertEqual(self.post("/api/cart/update", dict(items={"1": 2})).json["cart"], {"1": 2})

    def test_o_order_workflow(self):
        self.assertEqual(self.client.get("/api/orders/latest").status_code, 401)
        self.identity(1)
        self.assertEqual(self.post("/api/order/confirm", dict(user_id=1, total=1)).status_code, 400)
        self.post("/api/cart/add", dict(product_id=4))
        self.assertEqual(self.post("/api/checkout", {}).json["order_id"], 1)
        self.assertEqual(self.post("/api/order/confirm", dict(order_id=1)).json["total"], 15)
        self.assertEqual(len(self.client.get("/api/orders/latest").json), 1)
        self.identity(3)
        self.assertEqual(self.client.get("/api/orders/latest").json, [])
        self.assertEqual(self.post("/api/order/confirm", dict(order_id=1)).status_code, 404)
        self.identity(1)
        self.sql("UPDATE orders SET status='pending'")
        self.assertEqual(self.post("/api/orders/1/cancel").status_code, 409)
        self.assertEqual(self.sql("SELECT store_credit FROM users WHERE id=1"), (485,))

    def test_p_binding_and_replay(self):
        self.assertEqual(self.post("/verify-2fa", dict(code="")).status_code, 401)
        code = self.begin()
        pending = self.client.get_cookie("session").value
        for data in (dict(code=""), dict(code=code, target_email="admin@example.test"),
                     dict(code=code, email="bob@example.test")):
            self.assertEqual(self.post("/verify-2fa", data).status_code, 401)
            self.assertEqual(self.client.get("/api/orders/latest").status_code, 401)
        self.assertEqual(self.post("/verify-2fa", dict(code=code)).json["user_id"], 1)
        self.client.set_cookie("session", pending)
        self.assertEqual(self.post("/verify-2fa", dict(code=code)).status_code, 401)

    def test_p_expiration_and_budget(self):
        code = self.begin()
        self.sql("UPDATE challenges SET expires=0")
        self.assertEqual(self.post("/verify-2fa", dict(code=code)).status_code, 401)
        self.begin()
        for _ in range(5):
            self.assertEqual(self.post("/verify-2fa", dict(code="invalid")).status_code, 401)
        self.assertEqual(self.post("/verify-2fa", dict(code=self.begin())).status_code, 429)
        self.assertEqual(self.client.get("/api/orders/latest").status_code, 401)
