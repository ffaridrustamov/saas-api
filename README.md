# Lab 9: SaaS tətbiqi üçün CI/CD pipeline

Lab 8-dəki REST API üçün GitHub Actions pipeline-ı.

## Pipeline nə edir?
Hər `git push` və ya Pull Request zamanı avtomatik olaraq:
1. **Lint** (flake8): kod üslubunu yoxlayır
2. **Test** (pytest): 10 avtomatik test (parol, token, rol icazələri)
3. **Docker image**: testlər keçərsə image yığılır, `main` budağında GitHub Container Registry-yə (ghcr.io) yüklənir

Testlərdən biri uğursuz olarsa, Docker mərhələsi başlamır.

## Lokal yoxlama
```
pip install -r requirements-dev.txt
flake8 .
pytest -v
```

## Qeyd
`.env` faylı `.gitignore`-dadır və GitHub-a yüklənməməlidir (parol var).
