# Screenshot checklist - capture from the running application

Capture screenshots only after installing dependencies, migrating SQLite and running the Django application. Screenshots must show the actual working project, not mockups.

1. `01-login-page.png` - Homepage/login form.
2. `02-captcha-after-three-failures.png` - CAPTCHA visible after three incorrect passwords.
3. `03-lockout-timer.png` - Account locked after the fifth incorrect password with a five-minute countdown.
4. `04-email-otp.png` - OTP verification screen after a high-risk login. Remove or obscure the actual OTP from any email screenshot.
5. `05-login-history.png` - User login history showing date/time, IP, device, location and risk score.
6. `06-new-device-email.png` - Actual new-device notification email, with private email addresses redacted where appropriate.
7. `07-admin-dashboard.png` - Administrator dashboard.
8. `08-failed-login-chart.png` - Failed-login graph containing records generated through test activity.
9. `09-honeypot-alert.png` - Critical honeypot alert in the dashboard and/or administrator email.
10. `10-ip-blocking.png` - An IP block action and resulting blocked event.
11. `11-blocked-users.png` - Active five-minute lockouts in the administrator view.
12. `12-backend-data.png` - SQLite records viewed using a database viewer, showing test records only and no OTP plaintext or credentials.

## Test account preparation

1. Create a staff administrator using `python manage.py createsuperuser`.
2. Sign in to `/django-admin/` and create a standard test user with an email address.
3. Configure Gmail SMTP before capturing actual email evidence.
4. Enable GeoIP only after reviewing the README privacy note. Localhost IP addresses will not resolve to city coordinates.
5. Use separate browser profiles or clear the `auth_device_id` cookie to test a new device.
6. For impossible travel evidence, use the automated test that supplies Kalyan/Delhi coordinates. Do not change the app's client-supplied location because the production login endpoint does not accept location overrides.

Store the final images in this folder. Do not include personal credentials, real OTPs or private user information in screenshots.
