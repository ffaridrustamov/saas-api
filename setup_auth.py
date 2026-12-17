"""
Bir dəfə işlədilir: users cədvəlinə password_hash sütunu əlavə edir
və bütün demo istifadəçilərə parol təyin edir (parollar hash olunaraq saxlanılır).
İşə salmaq:  python setup_auth.py
"""
from app import connect, hash_password

DEMO_PASSWORD = "Test1234"

db = connect()
with db.cursor() as c:
    c.execute("SHOW COLUMNS FROM users LIKE 'password_hash'")
    if not c.fetchone():
        c.execute("ALTER TABLE users ADD COLUMN password_hash VARCHAR(255) NULL")
        print("password_hash sütunu əlavə edildi")
    c.execute("SELECT user_id FROM users")
    for row in c.fetchall():
        c.execute("UPDATE users SET password_hash=%s WHERE user_id=%s",
                  (hash_password(DEMO_PASSWORD), row["user_id"]))
db.commit()

with db.cursor() as c:
    c.execute("SELECT u.email, u.role, t.tenant_name FROM users u "
              "JOIN tenants t ON t.tenant_id=u.tenant_id ORDER BY u.user_id")
    print("\nDemo istifadəçilər (hamısının parolu: %s)" % DEMO_PASSWORD)
    for r in c.fetchall():
        print(f"  {r['email']:<24} {r['role']:<8} {r['tenant_name']}")
db.close()
