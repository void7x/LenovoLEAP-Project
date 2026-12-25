# Authentication Security Capstone Project

**Project:** Authentication Security - Secure Login System with Login Monitoring and Alerts  
**Student:** Sahil Ahire  
**Stack:** Python, Django, HTML, CSS, JavaScript and SQLite

## Why this project

The selected problem statement is: **“Weak login systems allow unauthorized access due to lack of proper validation.”** This project adds validation and monitoring around the login process so repeated password guessing and suspicious sign-ins can be detected and handled.

## What the application does

The application includes the following requested features:

1. Username and password authentication.
2. Five-minute username lockout after five incorrect passwords.
3. Arithmetic CAPTCHA after three failed attempts.
4. User-specific successful login history.
5. Email alert for a previously unseen browser/device, including “Was this you?”.
6. Login risk score from 0 to 100.
7. Email OTP verification for high-risk logins.
8. Impossible-travel checks using available login coordinates.
9. Decoy honeypot administrator username with an alert to the real administrator.
10. Staff-only dashboard with recent events, failed-login graph and blocked accounts/IPs.
11. Administrator IP blocking.
12. Two-minute inactivity session timeout.

## Risk scoring

The score uses the three indicators in the project specification:

| Indicator | Points |
|---|---:|
| New device | 35 |
| New location | 35 |
| Night-time login (22:00-06:00, Asia/Kolkata) | 30 |
| **Maximum** | **100** |

The normal high-risk threshold is 80. A login with all three indicators scores 100 and requires email OTP verification.

## Run it on Windows

Open PowerShell in the folder containing `manage.py`:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` with a fresh Django secret key and your Gmail SMTP settings. Use a Google App Password, not the regular Gmail password. Keep `.env` private; it is excluded by `.gitignore`.

Then run:

```powershell
python manage.py check
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open these local pages:

- Login: http://127.0.0.1:8000/
- Django admin: http://127.0.0.1:8000/django-admin/
- Security dashboard: http://127.0.0.1:8000/security-admin/

## Run the tests

```powershell
python manage.py test security.tests -v 2
```

The project owner ran the checks on Windows with Python 3.13.14 and Django 5.2.20. Django's system check passed, migrations completed, and **22 automated tests passed**. The owner also confirmed real Gmail SMTP delivery, new-device alerts, honeypot alerts and the principal browser flows. See [TEST_RESULTS.md](TEST_RESULTS.md) for the recorded outcomes.

## Location and privacy note

IP geolocation is approximate and disabled by default (`GEOIP_LOOKUP_ENABLED=False`). When enabled, the application sends a public IP address to `ipapi.co` over HTTPS to obtain approximate location data. Localhost and private IP addresses do not provide geographic coordinates. The Kalyan-to-Delhi impossible-travel calculation and blocking path pass controlled-data automated tests; live public-IP geolocation has not yet been verified.

## Screenshots and submission report

Use [the screenshot checklist](docs/SCREENSHOT_CHECKLIST.md) and place genuine screenshots in `docs/screenshots/`. The project owner reported taking the screenshots locally, but the archive used to publish this branch did not contain their image files. They still need to be added to this folder and embedded in the final DOCX/PDF submission report.

The full eight-section report draft is in [PROJECT_REPORT.md](PROJECT_REPORT.md). This repository contains the source code and project documentation; the final submission document should be reviewed again after the screenshots are added.

## Repository

The project is maintained on the `authentication-security` branch of [LenovoLEAP-Project](https://github.com/void7x/LenovoLEAP-Project/tree/authentication-security). The default `main` branch is kept as the repository introduction.

Do not commit `.env`, Gmail App Passwords, Django secret keys, local SQLite databases or personal test data.
