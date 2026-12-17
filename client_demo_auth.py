"""
Lab 8 testi: giriş (identifikasiya) və rola əsaslı icazə (avtorizasiya).
API işləməlidir:  uvicorn app:app --reload
"""
import os
import requests

BASE = os.getenv("API_URL", "http://127.0.0.1:8000")
PASSWORD = "Test1234"


def call(step, method, path, token=None, **kw):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    r = requests.request(method, BASE + path, headers=headers, **kw)
    print(f"\n[{step}] {method} {path} -> {r.status_code}")
    if r.content:
        print(r.json())
    return r


def login(email, password=PASSWORD):
    r = requests.post(BASE + "/login", data={"username": email, "password": password})
    return r.json().get("access_token")


# --- İdentifikasiya: kimsən? ---
r = call("1 Yanlış parol", "POST", "/login", data={"username": "aygun@azertech.az", "password": "yanlis"})
admin = login("aygun@azertech.az")
print("\n[2 Uğurlu giriş] Aygün (admin) token aldı:", admin[:25] + "...")
call("3 Mənim kimliyim", "GET", "/me", admin)
call("4 Token olmadan sorğu (401 gözlənilir)", "GET", "/products")
call("5 Saxta token (401 gözlənilir)", "GET", "/products", admin[:-3] + "xyz")

# --- Avtorizasiya: nə edə bilərsən? ---
user = login("rashad@azertech.az")
call("6 Rəşad (user) məhsul yaradır (403 gözlənilir)", "POST", "/products", user,
     json={"product_name": "Maus", "price": 30})
call("7 Rəşad (user) gəlir hesabatına baxır (403 gözlənilir)", "GET", "/report/revenue", user)
call("8 Aygün (admin) gəlir hesabatına baxır", "GET", "/report/revenue", admin)

manager = login("elnur@bakuretail.az")
r = call("9 Elnur (manager) məhsul yaradır", "POST", "/products", manager,
         json={"product_name": "Papaq", "price": 25})
pid = r.json()["product_id"]
call("10 Elnur (manager) məhsulu silir (403 gözlənilir)", "DELETE", f"/products/{pid}", manager)
admin2 = login("leyla@bakuretail.az")
call("11 Leyla (admin) məhsulu silir", "DELETE", f"/products/{pid}", admin2)

# --- Kirayəçi izolyasiyası token-dan gəlir ---
call("12 Elnur yalnız BakuRetail məhsullarını görür", "GET", "/products", manager)
