"""Application services for login risk, device/location signals and security email."""
import hashlib
import ipaddress
import json
import math
import secrets
import urllib.error
import urllib.request
from datetime import datetime, time as datetime_time

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.mail import send_mail
from django.utils import timezone

from .models import LoginEvent, SecurityAlert, TrustedDevice


def normalize_username(value):
    return (value or "").strip().casefold()[:150]


def get_client_ip(request):
    """Use REMOTE_ADDR unless the direct peer is an explicitly trusted proxy."""
    remote_addr = request.META.get("REMOTE_ADDR", "")
    try:
        remote_addr = str(ipaddress.ip_address(remote_addr))
    except ValueError:
        return None
    trusted = set(getattr(settings, "TRUSTED_PROXY_IPS", []))
    if remote_addr in trusted:
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(forwarded))
        except ValueError:
            return remote_addr
    return remote_addr


def get_device_label(user_agent):
    ua = (user_agent or "").lower()
    if "android" in ua:
        platform = "Android"
    elif "iphone" in ua or "ipad" in ua or "ios" in ua:
        platform = "iOS"
    elif "windows" in ua:
        platform = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        platform = "macOS"
    elif "linux" in ua:
        platform = "Linux"
    else:
        platform = "Unknown platform"

    if "edg/" in ua:
        browser = "Edge"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "chrome/" in ua and "chromium" not in ua:
        browser = "Chrome"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    else:
        browser = "Unknown browser"
    return f"{browser} on {platform}"


def hash_device_token(token):
    return hashlib.sha256((token or "missing-device-token").encode("utf-8")).hexdigest()


def lookup_location(ip_address):
    """Optional approximate IP geolocation; sends the public IP to ipapi.co when enabled."""
    if not ip_address or not getattr(settings, "GEOIP_LOOKUP_ENABLED", False):
        return {"location": "Unavailable", "country": "", "latitude": None, "longitude": None}
    try:
        parsed = ipaddress.ip_address(ip_address)
        if not parsed.is_global:
            return {"location": "Unavailable (private/local IP)", "country": "", "latitude": None, "longitude": None}
    except ValueError:
        return {"location": "Unavailable", "country": "", "latitude": None, "longitude": None}

    url = f"https://ipapi.co/{ip_address}/json/"
    request = urllib.request.Request(url, headers={"User-Agent": "AuthenticationSecurityCapstone/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=settings.GEOIP_LOOKUP_TIMEOUT) as response:
            payload = json.loads(response.read(200_000).decode("utf-8"))
        city = payload.get("city") or ""
        region = payload.get("region") or ""
        country = payload.get("country_name") or ""
        location = ", ".join(part for part in (city, region, country) if part) or "Unavailable"
        lat = float(payload["latitude"]) if payload.get("latitude") is not None else None
        lon = float(payload["longitude"]) if payload.get("longitude") is not None else None
        return {"location": location, "country": country, "latitude": lat, "longitude": lon}
    except (OSError, ValueError, KeyError, urllib.error.URLError, TimeoutError):
        return {"location": "Unavailable", "country": "", "latitude": None, "longitude": None}


def _parse_hhmm(value):
    hour, minute = value.split(":", 1)
    return datetime_time(hour=int(hour), minute=int(minute))


def is_night_time(moment=None):
    moment = moment or timezone.localtime()
    current = moment.timetz().replace(tzinfo=None)
    start = _parse_hhmm(settings.NIGHT_TIME_START)
    end = _parse_hhmm(settings.NIGHT_TIME_END)
    if start <= end:
        return start <= current < end
    return current >= start or current < end


def calculate_risk(user, device_hash, location_data, moment=None):
    """Scoring: new device 35, new location 35, night login 30; High >= configured 80."""
    previous = LoginEvent.objects.filter(user=user, is_successful=True).exclude(location__in=["", "Unavailable"]).order_by("-timestamp").first()
    new_device = not TrustedDevice.objects.filter(user=user, device_hash=device_hash).exists()
    current_location = location_data.get("location") or "Unavailable"
    new_location = bool(previous and current_location not in ("", "Unavailable") and previous.location.casefold() != current_location.casefold())
    night = is_night_time(moment)

    score = (35 if new_device else 0) + (35 if new_location else 0) + (30 if night else 0)
    score = min(100, max(0, score))
    threshold = settings.HIGH_RISK_THRESHOLD
    level = "high" if score >= threshold else ("medium" if score >= 30 else "low")
    reasons = []
    if new_device:
        reasons.append("New device")
    if new_location:
        reasons.append("New location")
    if night:
        reasons.append("Night-time login")
    if not reasons:
        reasons.append("No configured risk indicators detected")
    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "new_device": new_device,
        "new_location": new_location,
        "night_time": night,
    }


def haversine_km(lat1, lon1, lat2, lon2):
    radius = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = math.sin(dlat / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlon / 2) ** 2
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def detect_impossible_travel(user, current_location, moment=None):
    """Return a reason if movement from the last successful login is implausibly fast."""
    if current_location.get("latitude") is None or current_location.get("longitude") is None:
        return None
    previous = LoginEvent.objects.filter(
        user=user,
        is_successful=True,
        latitude__isnull=False,
        longitude__isnull=False,
    ).order_by("-timestamp").first()
    if not previous:
        return None
    moment = moment or timezone.now()
    elapsed_hours = (moment - previous.timestamp).total_seconds() / 3600
    if elapsed_hours <= 0:
        return None
    distance = haversine_km(previous.latitude, previous.longitude, current_location["latitude"], current_location["longitude"])
    speed = distance / elapsed_hours
    if speed > settings.IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH:
        return f"Travel of {distance:.0f} km in {elapsed_hours * 60:.1f} minutes exceeds the configured travel-speed threshold."
    return None


def deliver_email(subject, body, recipient):
    if not recipient or not settings.EMAIL_HOST_USER or not settings.EMAIL_HOST_PASSWORD:
        return "not_configured", "SMTP recipient or Gmail credentials are not configured."
    try:
        sent = send_mail(subject, body, settings.DEFAULT_FROM_EMAIL, [recipient], fail_silently=False)
        if sent == 1:
            return "sent", ""
        return "failed", "SMTP backend did not confirm delivery."
    except Exception as exc:  # surfaced in admin alert; never show credentials to users
        return "failed", f"{type(exc).__name__}: {str(exc)[:350]}"


def create_security_alert(kind, severity, message, username="", ip_address=None, email_subject=None, email_body=None, recipient=None):
    status, error = "not_required", ""
    if email_subject:
        status, error = deliver_email(email_subject, email_body or message, recipient)
    return SecurityAlert.objects.create(
        kind=kind,
        severity=severity,
        message=message,
        username=username,
        ip_address=ip_address,
        email_status=status,
        email_error=error,
    )


def make_captcha():
    left = secrets.randbelow(8) + 2
    right = secrets.randbelow(8) + 2
    return f"{left} + {right}", str(left + right)


def create_otp_code():
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(code):
    return make_password(code)


def verify_otp(code, code_hash):
    return check_password(code, code_hash)
