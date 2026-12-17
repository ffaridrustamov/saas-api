"""
Laboratoriya 8: İstifadəçi identifikasiyası və avtorizasiyanın tətbiqi
Lab 7-dəki REST API-yə əlavə edilib:
  1) İdentifikasiya: e-poçt + parol ilə /login, nəticədə JWT token
  2) Avtorizasiya:   token-dakı rola görə (admin / manager / user) icazə
Kirayəçi artıq başlıqdan yox, token-dan götürülür (X-Tenant-ID ləğv edildi).
"""
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
from typing import List, Literal

import jwt

import certifi
import pymysql
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from pymysql.cursors import DictCursor

load_dotenv()

app = FastAPI(
    title="SaaS Multi-Tenant REST API (Lab 8: identifikasiya və avtorizasiya)",
    description="Lab 8: JWT ilə giriş və rola əsaslı icazələr",
    version="2.0.0",
)


# ---------- Verilənlər bazası bağlantısı ----------
def connect():
    kw = dict(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "4000")),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "saas_lab6"),
        charset="utf8mb4",
        cursorclass=DictCursor,
    )
    if os.getenv("DB_SSL", "true").lower() == "true":
        kw["ssl"] = {"ca": os.getenv("DB_CA") or certifi.where()}
    return pymysql.connect(**kw)


def get_db():
    db = connect()
    try:
        yield db
    finally:
        db.close()


# ---------- Parol və token (identifikasiya) ----------
JWT_SECRET = os.getenv("JWT_SECRET")
if not JWT_SECRET:
    raise RuntimeError(".env faylında JWT_SECRET təyin edilməlidir")
TOKEN_MINUTES = 30


def hash_password(password: str, iterations: int = 200_000) -> str:
    """Parol heç vaxt açıq saxlanmır: duz (salt) + PBKDF2 hash."""
    salt = os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2${iterations}${salt.hex()}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt, h = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
    except ValueError:
        return False
    return hmac.compare_digest(calc.hex(), h)


def create_token(user: dict) -> str:
    payload = {
        "sub": str(user["user_id"]),
        "tenant_id": user["tenant_id"],
        "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(minutes=TOKEN_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


oauth2 = OAuth2PasswordBearer(tokenUrl="/login")


def current_user(token: str = Depends(oauth2)) -> dict:
    """Token-u yoxlayır. Etibarsızdırsa 401 qaytarır."""
    try:
        p = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token-un vaxtı bitib", headers={"WWW-Authenticate": "Bearer"})
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Yanlış token", headers={"WWW-Authenticate": "Bearer"})
    return {"user_id": int(p["sub"]), "tenant_id": p["tenant_id"], "role": p["role"]}


def current_tenant(user: dict = Depends(current_user)) -> int:
    """Kirayəçi artıq token-dan gəlir, istifadəçi onu dəyişə bilməz."""
    return user["tenant_id"]


def require_roles(*roles):
    """Avtorizasiya: rol icazə verilənlər siyahısında deyilsə 403."""
    def check(user: dict = Depends(current_user)) -> dict:
        if user["role"] not in roles:
            raise HTTPException(403, f"Bu əməliyyat üçün icazə yoxdur (lazım olan rol: {', '.join(roles)})")
        return user
    return check


# ---------- Sxemlər ----------
class ProductIn(BaseModel):
    product_name: str = Field(min_length=1, max_length=100)
    price: float = Field(gt=0)


class UserIn(BaseModel):
    full_name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=3, max_length=120)
    password: str = Field(min_length=8, max_length=100)
    role: Literal["admin", "manager", "user"] = "user"


class ItemIn(BaseModel):
    product_id: int
    quantity: int = Field(ge=1)


class OrderIn(BaseModel):
    items: List[ItemIn] = Field(min_length=1)


def fetch_one(db, sql, args):
    with db.cursor() as c:
        c.execute(sql, args)
        return c.fetchone()


def fetch_all(db, sql, args=()):
    with db.cursor() as c:
        c.execute(sql, args)
        return c.fetchall()


def num(row):
    """Decimal dəyərləri JSON üçün float-a çevirir."""
    return {k: (float(v) if hasattr(v, "as_tuple") else v) for k, v in row.items()}


# ---------- Giriş (identifikasiya) ----------
@app.post("/login", tags=["Autentifikasiya"])
def login(form: OAuth2PasswordRequestForm = Depends(), db=Depends(get_db)):
    """username sahəsinə e-poçt yazılır. Uğurlu olarsa JWT token qaytarılır."""
    row = fetch_one(db, "SELECT user_id, tenant_id, role, password_hash FROM users WHERE email=%s",
                    (form.username,))
    if not row or not row["password_hash"] or not verify_password(form.password, row["password_hash"]):
        raise HTTPException(401, "E-poçt və ya parol yanlışdır", headers={"WWW-Authenticate": "Bearer"})
    return {"access_token": create_token(row), "token_type": "bearer"}


@app.get("/me", tags=["Autentifikasiya"])
def me(user: dict = Depends(current_user), db=Depends(get_db)):
    """Token sahibinin kimliyi."""
    row = fetch_one(db, "SELECT u.full_name, u.email, t.tenant_name FROM users u "
                        "JOIN tenants t ON t.tenant_id=u.tenant_id WHERE u.user_id=%s", (user["user_id"],))
    return {**user, **row}


# ---------- Ümumi ----------
@app.get("/health", tags=["Sistem"])
def health(db=Depends(get_db)):
    """API və bulud verilənlər bazası bağlantısının yoxlanması."""
    row = fetch_one(db, "SELECT VERSION() AS server_version, DATABASE() AS db", ())
    return {"status": "ok", **row}


@app.get("/tenants", tags=["Sistem"])
def list_tenants(db=Depends(get_db)):
    return fetch_all(db, "SELECT tenant_id, tenant_name, plan FROM tenants WHERE is_active=1")


# ---------- Məhsullar (tam CRUD) ----------
@app.get("/products", tags=["Məhsullar"])
def list_products(tid: int = Depends(current_tenant), db=Depends(get_db)):
    rows = fetch_all(db, "SELECT product_id, product_name, price FROM products "
                         "WHERE tenant_id=%s ORDER BY product_id", (tid,))
    return [num(r) for r in rows]


@app.get("/products/{product_id}", tags=["Məhsullar"])
def get_product(product_id: int, tid: int = Depends(current_tenant), db=Depends(get_db)):
    row = fetch_one(db, "SELECT product_id, product_name, price FROM products "
                        "WHERE product_id=%s AND tenant_id=%s", (product_id, tid))
    if not row:
        raise HTTPException(404, "Məhsul tapılmadı")
    return num(row)


@app.post("/products", status_code=201, tags=["Məhsullar"],
          dependencies=[Depends(require_roles("admin", "manager"))])
def create_product(body: ProductIn, tid: int = Depends(current_tenant), db=Depends(get_db)):
    with db.cursor() as c:
        c.execute("INSERT INTO products (tenant_id, product_name, price) VALUES (%s,%s,%s)",
                  (tid, body.product_name, body.price))
        new_id = c.lastrowid
    db.commit()
    return {"product_id": new_id, **body.model_dump()}


@app.put("/products/{product_id}", tags=["Məhsullar"],
         dependencies=[Depends(require_roles("admin", "manager"))])
def update_product(product_id: int, body: ProductIn,
                   tid: int = Depends(current_tenant), db=Depends(get_db)):
    with db.cursor() as c:
        c.execute("UPDATE products SET product_name=%s, price=%s "
                  "WHERE product_id=%s AND tenant_id=%s",
                  (body.product_name, body.price, product_id, tid))
        found = c.rowcount
    db.commit()
    if not found and not fetch_one(db, "SELECT 1 FROM products WHERE product_id=%s AND tenant_id=%s",
                                   (product_id, tid)):
        raise HTTPException(404, "Məhsul tapılmadı")
    return {"product_id": product_id, **body.model_dump()}


@app.delete("/products/{product_id}", status_code=204, tags=["Məhsullar"],
            dependencies=[Depends(require_roles("admin"))])
def delete_product(product_id: int, tid: int = Depends(current_tenant), db=Depends(get_db)):
    with db.cursor() as c:
        c.execute("DELETE FROM products WHERE product_id=%s AND tenant_id=%s", (product_id, tid))
        found = c.rowcount
    db.commit()
    if not found:
        raise HTTPException(404, "Məhsul tapılmadı")
    return Response(status_code=204)


# ---------- İstifadəçilər ----------
@app.get("/users", tags=["İstifadəçilər"])
def list_users(tid: int = Depends(current_tenant), db=Depends(get_db)):
    return fetch_all(db, "SELECT user_id, full_name, email, role FROM users "
                         "WHERE tenant_id=%s ORDER BY user_id", (tid,))


@app.post("/users", status_code=201, tags=["İstifadəçilər"],
          dependencies=[Depends(require_roles("admin"))])
def create_user(body: UserIn, tid: int = Depends(current_tenant), db=Depends(get_db)):
    try:
        with db.cursor() as c:
            c.execute("INSERT INTO users (tenant_id, full_name, email, role, password_hash) "
                      "VALUES (%s,%s,%s,%s,%s)",
                      (tid, body.full_name, body.email, body.role, hash_password(body.password)))
            new_id = c.lastrowid
        db.commit()
    except pymysql.err.IntegrityError:
        raise HTTPException(409, "Bu e-poçt həmin kirayəçidə artıq mövcuddur")
    return {"user_id": new_id, **body.model_dump(exclude={"password"})}


# ---------- Sifarişlər ----------
@app.get("/orders", tags=["Sifarişlər"])
def list_orders(tid: int = Depends(current_tenant), db=Depends(get_db)):
    return fetch_all(db, "SELECT o.order_id, u.full_name AS created_by, o.order_date, o.status "
                         "FROM orders o JOIN users u ON u.user_id=o.user_id AND u.tenant_id=o.tenant_id "
                         "WHERE o.tenant_id=%s ORDER BY o.order_id", (tid,))


@app.get("/orders/{order_id}", tags=["Sifarişlər"])
def get_order(order_id: int, tid: int = Depends(current_tenant), db=Depends(get_db)):
    order = fetch_one(db, "SELECT order_id, user_id, order_date, status FROM orders "
                          "WHERE order_id=%s AND tenant_id=%s", (order_id, tid))
    if not order:
        raise HTTPException(404, "Sifariş tapılmadı")
    items = fetch_all(db, "SELECT p.product_name, oi.quantity, p.price, p.price*oi.quantity AS line_total "
                          "FROM order_items oi JOIN products p ON p.product_id=oi.product_id "
                          "AND p.tenant_id=oi.tenant_id WHERE oi.order_id=%s AND oi.tenant_id=%s",
                      (order_id, tid))
    items = [num(i) for i in items]
    return {**order, "items": items, "total": round(sum(i["line_total"] for i in items), 2)}


@app.post("/orders", status_code=201, tags=["Sifarişlər"])
def create_order(body: OrderIn, user: dict = Depends(current_user), db=Depends(get_db)):
    """Sifariş həmişə token sahibinin adından yaradılır."""
    tid = user["tenant_id"]
    for it in body.items:
        if not fetch_one(db, "SELECT 1 FROM products WHERE product_id=%s AND tenant_id=%s",
                         (it.product_id, tid)):
            raise HTTPException(404, f"Məhsul {it.product_id} bu kirayəçiyə aid deyil")
    try:
        with db.cursor() as c:
            c.execute("INSERT INTO orders (tenant_id, user_id, order_date, status) "
                      "VALUES (%s,%s,CURDATE(),'new')", (tid, user["user_id"]))
            order_id = c.lastrowid
            for it in body.items:
                c.execute("INSERT INTO order_items (tenant_id, order_id, product_id, quantity) "
                          "VALUES (%s,%s,%s,%s)", (tid, order_id, it.product_id, it.quantity))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return get_order(order_id, tid, db)


# ---------- Hesabat ----------
@app.get("/report/revenue", tags=["Hesabat"],
         dependencies=[Depends(require_roles("admin", "manager"))])
def revenue(tid: int = Depends(current_tenant), db=Depends(get_db)):
    row = fetch_one(db, "SELECT COALESCE(SUM(p.price*oi.quantity),0) AS total_revenue, "
                        "COUNT(DISTINCT oi.order_id) AS order_count "
                        "FROM order_items oi JOIN products p ON p.product_id=oi.product_id "
                        "AND p.tenant_id=oi.tenant_id WHERE oi.tenant_id=%s", (tid,))
    return {"tenant_id": tid, **num(row)}
