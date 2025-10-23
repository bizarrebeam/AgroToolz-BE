```markdown
# AgroToolz-BE

Back-end service untuk platform **AgroToolz** — aplikasi manajemen alat dan pakar pertanian berbasis web.

---

## 🚀 Tech Stack

- **Python 3.13**
- **Django 4.2**
- **Django REST Framework**
- **PostgreSQL** (default, bisa juga SQLite untuk dev)
- **Docker**
- **GitLab CI/CD**
- **WhiteNoise** (static file serving)
- **JWT Authentication**

---

## ✨ Fitur Utama

- **Manajemen User**  
  - Registrasi, login, logout, JWT refresh
  - Role-based access (admin, user)
  - Proteksi brute-force login (throttling, lockout)
- **Manajemen Alat & Pakar**  
  - CRUD data alat pertanian
  - CRUD data pakar
- **API Publik & Privat**  
  - Endpoint RESTful untuk frontend dan integrasi eksternal
- **Admin Panel**  
  - Django Admin untuk pengelolaan data
- **Keamanan**  
  - Middleware custom untuk header keamanan
  - Rate limiting & anti-spam
  - CSRF & session protection
- **Testing**  
  - Unit test dengan pytest & coverage report

---

## 📁 Struktur Direktori

```
agrootoolz-be/
│
├── AgrooToolz_BE/         # Django project settings & wsgi/asgi
├── auth_service/          # App utama: user, auth, middleware, permissions, throttling
├── docs/                  # Dokumentasi
├── .gitlab-ci/            # CI/CD pipeline scripts & variables
├── Dockerfile             # Docker build config
├── requirements.txt       # Python dependencies
├── manage.py              # Django CLI
├── .env                   # Environment variables (jangan upload ke repo publik)
└── ...
```

---

## ⚙️ Cara Menjalankan Lokal

1. **Clone repo**
   ```bash
   git clone <repo-url>
   cd agrootoolz-be
   ```

2. **Buat virtual environment & install dependencies**
   ```bash
   python -m venv env
   source env/bin/activate  # (Linux/macOS)
   env\Scripts\activate     # (Windows)
   pip install -r requirements.txt
   ```

3. **Set environment variable**  
   Buat file `.env` (lihat contoh di repo).

4. **Migrate database**
   ```bash
   python manage.py migrate
   ```

5. **Jalankan server**
   ```bash
   python manage.py runserver
   ```

---

## 🐳 Jalankan dengan Docker

1. **Build image**
   ```bash
   docker build -t agrotoolz-be .
   ```

2. **Jalankan container**
   ```bash
   docker run -p 8000:8000 --env-file .env agrotoolz-be
   ```

---

## 🚦 Deployment (CI/CD)

- **GitLab CI/CD** otomatis build & deploy ke server PKPL UI
- Pipeline: build → test → push Docker image → deploy ke Kubernetes
- Variabel environment diatur di `.gitlab-ci/variables.yml` dan GitLab CI/CD Settings

---

## 🔑 Environment Variables (Contoh)

```
PODS_SECRET_KEY=your-django-secret
PODS_DB_NAME=nama_db
PODS_DB_USERNAME=username
PODS_DB_PASSWORD=password
PODS_DB_HOST=host
PODS_DB_PORT=5432
PODS_DEBUG=False
PODS_DJANGO_ENV=production
```

---

## 🧪 Testing

- Jalankan unit test:
  ```bash
  pytest
  ```
- Lihat coverage:
  ```bash
  pytest --cov=.
  ```

---

## 📚 Dokumentasi

- Lihat folder `docs/` untuk dokumentasi API dan arsitektur.
- API endpoint: `/api/` (lihat detail di docs atau OpenAPI schema jika tersedia)

---

## 👥 Kontributor

- Adelya Amanda (2306165616)
- Kelompok 45 PKPL AgroToolz

---

## 📝 Lisensi

Proyek ini untuk keperluan pembelajaran PKPL Fasilkom UI.

---
```
