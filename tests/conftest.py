import os

# app.py import olunmazdan əvvəl test üçün gizli açar təyin edilir
os.environ.setdefault("JWT_SECRET", "ci-test-ucun-uzun-gizli-aciq-0123456789")
