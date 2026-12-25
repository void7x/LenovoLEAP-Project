# Authentication Security - Secure Login System with Login Monitoring and Alerts

**Student:** Sahil Ahire  
**Programme:** B.Sc. Cybersecurity  
**Institution:** Birla College, Kalyan  
**Project area:** Authentication Security

## 1. Selected Problem Statement and Reason for Selection

**Selected problem statement:** “Weak login systems allow unauthorized access due to lack of proper validation.”

**Selected project idea:** “A secure login system with basic authentication and alerts.”

This issue matters because username-and-password login is a common way to access web applications. If a system does not limit repeated failed attempts or notice unusual sign-ins, an account may be exposed to password guessing or the misuse of stolen credentials. This project focuses on the login process and the security controls specified for the capstone.

## 2. Problem Statement

The problem exists in web applications that rely on username-and-password authentication but do not adequately validate repeated attempts or monitor suspicious sign-ins. Users are affected when someone guesses their password, uses compromised credentials, or accesses the account from an unfamiliar device without the activity being noticed.

The issue is serious because unauthorized access may expose information available through an account. If the system has no lockout, login history, security alerts or administrator monitoring, suspicious activity may continue without the user or administrator recognizing it.

## 3. Proposed Solution

The project is a Django web application with a secure login page and supporting authentication-security controls. The user enters a username and password. The application validates the credentials, records successful sign-ins and applies additional checks based on failed attempts, device identity, available location data and login time.

The system shows CAPTCHA after three failed passwords and applies a five-minute lockout after the fifth failed password. High-risk sign-ins require an OTP sent to the registered email address. The application also records login history, sends new-device notifications, detects the configured honeypot account, and lets staff administrators review activity and block suspicious IP addresses.

The application is intended for users who sign in and staff administrators who monitor authentication activity. It is an educational capstone project, not a claim of enterprise-grade identity management or a production security certification.

## 4. Project Features

### 4.1 Basic Login System
Users authenticate with a username and password through Django's authentication system. Passwords are stored using Django's password-hashing facilities.

### 4.2 Brute Force Detection
The application tracks incorrect passwords by normalized username. Five incorrect attempts trigger a five-minute lockout with a visible countdown.

### 4.3 CAPTCHA After Three Failed Attempts
An arithmetic CAPTCHA appears after three incorrect password attempts. The submitted answer is checked on the server before another password attempt is processed.

### 4.4 Login History
An authenticated user can view their own successful login records. Each record shows date, time, IP address, device label, location availability and risk score.

### 4.5 New Device Alert
The application identifies a browser installation using a first-party device cookie. A previously unseen device triggers an email to the user's registered address containing “Was this you?”.

### 4.6 Login Risk Score
Each login is assessed on a 0-100 scale using new device (35 points), new location (35 points) and night-time login (30 points). Night-time is 22:00-06:00 in Asia/Kolkata; the normal High-risk threshold is 80.

### 4.7 Risk-Based OTP Verification
A High-risk login requires a six-digit email OTP before an authenticated session is established. The code is hashed, expires after five minutes and can be used once.

### 4.8 Impossible Travel Detection
The system compares coordinates from successful logins when location data is available. A travel speed above the configured threshold blocks the login; the Kalyan-to-Delhi-in-five-minutes example is covered by controlled-data tests.

### 4.9 Honeypot Account
The reserved `admin_backup` username acts as a decoy. Login attempts are rejected and create a critical administrator alert; the decoy is not a real privileged account.

### 4.10 Administrator Dashboard
A staff-only dashboard shows recent login events, security alerts, a seven-day failed-login graph, locked usernames and active blocked IP addresses.

### 4.11 IP Blocking
Staff administrators can block an IP address from the dashboard. The backend rejects login requests from active blocked IPs.

### 4.12 Session Timeout
Authenticated sessions expire after two minutes of inactivity. The server checks the idle timeout; browser activity signals reset the activity timestamp.

## 5. Technology Stack

| Technology | Use |
|---|---|
| Python | Backend programming language |
| Django | Authentication, sessions, application views, email and database integration |
| HTML5 | Page structure |
| CSS3 | Styling and responsive layout |
| JavaScript | Countdown, activity signals and dashboard refresh |
| SQLite | Local database for users and security records |
| Gmail SMTP | Delivery of OTPs and security alert emails |

## 6. Project Screenshots (Proof of Work)

The project owner reports capturing screenshots from the running local application. The source ZIP used for this repository snapshot did not contain those image files, so they are not yet stored in `docs/screenshots/`. The screenshots must be added and embedded in the final DOCX/PDF before portal submission. The repository's `docs/SCREENSHOT_CHECKLIST.md` lists the required evidence. Do not use mockups in place of genuine application screenshots.

## 7. Open Source Repository

**Repository:** https://github.com/void7x/LenovoLEAP-Project  
**Development branch:** `authentication-security`

The Django source code and project documentation are maintained on this branch. The default `main` branch contains the repository introduction.

## 8. Future Scope

Future work can improve the availability and accuracy of IP-based location information, extend verification in a deployed environment, and make the existing login and administrator pages easier to use on smaller screens. Any future improvement should remain focused on the selected Authentication Security problem.

## Verification Notes

On the project owner's Windows machine, `python manage.py check` passed, database migrations completed, and all 22 automated Django tests passed. Actual Gmail SMTP delivery was confirmed, including the new-device and honeypot alert emails. Live public-IP geolocation has not been verified because GeoIP remains disabled by default. See `TEST_RESULTS.md` for the detailed results and limitations.
