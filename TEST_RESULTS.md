# Test and verification results

## Environment used

- Operating system: Windows PowerShell
- Python: 3.13.14
- Django: 5.2.20
- Database: SQLite

## Automated checks run by the project owner

| Check | Result | Evidence |
|---|---|---|
| `python manage.py check` | PASS | `System check identified no issues (0 silenced).` |
| `python manage.py migrate` | PASS | Django applied the `admin`, `auth`, `contenttypes`, `security` and `sessions` migrations successfully. |
| `python manage.py test security.tests -v 2` | PASS | 22 tests found; all 22 passed in 19.576 seconds. |
| Focused impossible-travel tests | PASS | 4 tests passed in 2.599 seconds, including Kalyan-to-Delhi in five minutes and blocking the login. |
| Final risk configuration | PASS | `HIGH_RISK_THRESHOLD=80`; `GEOIP_LOOKUP_ENABLED=False`. |

## Manual application checks reported by the project owner

| Feature | Result | Notes |
|---|---|---|
| Basic login | PASS | Administrator login succeeded and login history was displayed. |
| CAPTCHA | PASS | CAPTCHA appeared after the third incorrect password attempt. |
| Brute-force lockout | PASS | Fifth incorrect attempt triggered a five-minute lockout and countdown. |
| Login history | PASS | Date/time, IP, browser/device label, location availability and risk score were displayed. Localhost correctly appeared as `127.0.0.1` with location unavailable. |
| New-device alert | PASS | A fresh browser session was detected and the actual email reached `void.rhx@gmail.com`. |
| Risk score | PARTIAL LIVE / AUTOMATED PASS | Live examples included 0/100 for a known device in daytime and 35/100 for a new device in daytime. Automated test verified 100/100 when all three risk indicators are supplied. |
| Risk-based OTP | PASS | A temporary threshold of 35 was used to trigger the flow on localhost. The actual OTP email arrived and successful verification led to the authenticated login-history page. The threshold was restored to 80 and rechecked. |
| Impossible travel | CONTROLLED-DATA PASS | Four focused tests passed. Live IP-based location detection was not tested because GeoIP remained disabled and localhost has no public geographic location. |
| Honeypot account | PASS | `admin_backup` login was rejected and the actual administrator alert email arrived. |
| Admin dashboard | PASS | Owner reported that the dashboard sections were opened and checked. |
| IP blocking | PASS | Blocking the current IP caused subsequent login requests to be rejected. The block was manually deactivated through Django shell to restore access. |
| Session timeout | PASS | The user was logged out after more than two minutes without activity and had to log in again. |

## Email verification

- Django read the Gmail SMTP settings from the local `.env` file.
- SMTP host: `smtp.gmail.com`; port: `587`.
- The test command returned `Emails sent: 1`.
- The test email was confirmed received at `void.rhx@gmail.com`.
- New-device and honeypot alert emails were also confirmed received.
- The Gmail App Password and Django secret key are local-only secrets and are not included in this repository.

## Important limitations

- `GEOIP_LOOKUP_ENABLED` is currently `False`. Live IP geolocation and live location-based impossible-travel detection are not verified. The Kalyan-to-Delhi calculation and blocking path passed controlled-data automated tests.
- The screenshot images captured by the project owner were not present in the ZIP used for this repository publication. Add them to `docs/screenshots/` before producing the final submission report.
- These results document the commands and manual outcomes reported by the project owner. They are not a claim of independent third-party security certification or production readiness.

## Repeat the checks

```powershell
python manage.py check
python manage.py migrate
python manage.py test security.tests -v 2
```
