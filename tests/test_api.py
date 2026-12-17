"""
Lab 9: avtomatik testlər. Bazaya qoşulma tələb olunmur, ona görə
GitHub Actions-da heç bir əlavə xidmət olmadan işləyir.
"""
import time

import jwt
from fastapi.testclient import TestClient

from app import app, create_token, get_db, hash_password, verify_password, JWT_SECRET


def fake_db():
    yield None


app.dependency_overrides[get_db] = fake_db
client = TestClient(app)


def auth(role):
    token = create_token({"user_id": 1, "tenant_id": 1, "role": role})
    return {"Authorization": f"Bearer {token}"}


# ---------- Parol ----------
def test_password_hash_and_verify():
    stored = hash_password("Test1234")
    assert stored != "Test1234"
    assert verify_password("Test1234", stored)


def test_wrong_password_rejected():
    assert not verify_password("yanlis", hash_password("Test1234"))


def test_same_password_gives_different_hash():
    assert hash_password("Test1234") != hash_password("Test1234")


# ---------- Token ----------
def test_token_contains_tenant_and_role():
    data = jwt.decode(auth("manager")["Authorization"].split()[1], JWT_SECRET, algorithms=["HS256"])
    assert data["tenant_id"] == 1
    assert data["role"] == "manager"


def test_no_token_returns_401():
    assert client.get("/products").status_code == 401


def test_fake_token_returns_401():
    r = client.get("/products", headers={"Authorization": "Bearer saxta.token.deyeri"})
    assert r.status_code == 401


def test_expired_token_returns_401():
    old = jwt.encode({"sub": "1", "tenant_id": 1, "role": "admin", "exp": int(time.time()) - 10},
                     JWT_SECRET, algorithm="HS256")
    assert client.get("/products", headers={"Authorization": f"Bearer {old}"}).status_code == 401


# ---------- Rola görə icazə ----------
def test_user_cannot_create_product():
    r = client.post("/products", headers=auth("user"), json={"product_name": "Maus", "price": 30})
    assert r.status_code == 403


def test_manager_cannot_delete_product():
    assert client.delete("/products/1", headers=auth("manager")).status_code == 403


def test_user_cannot_see_revenue():
    assert client.get("/report/revenue", headers=auth("user")).status_code == 403
