import ipaddress
import secrets
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, get_user_model, login, logout
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST

from .models import BlockedIP, FailedLoginState, LoginEvent, OTPChallenge, SecurityAlert, TrustedDevice
from .services import (
    calculate_risk,
    create_otp_code,
    create_security_alert,
    detect_impossible_travel,
    get_client_ip,
    get_device_label,
    hash_device_token,
    hash_otp,
    lookup_location,
    make_captcha,
    normalize_username,
    verify_otp,
)

User = get_user_model()


def _device_token(request):
    token = request.COOKIES.get("auth_device_id")
    if not token:
        token = secrets.token_urlsafe(32)
        request._new_device_token = token
    return token


def _set_device_cookie(response, request, token):
    if getattr(request, "_new_device_token", None):
        response.set_cookie(
            "auth_device_id",
            token,
            max_age=60 * 60 * 24 * 365,
            httponly=True,
            secure=not settings.DEBUG,
            samesite="Lax",
        )
    return response


def _captcha_context(request, state):
    required = state.failure_count >= 3
    question = ""
    if required:
        if not request.session.get("login_captcha_question") or not request.session.get("login_captcha_answer"):
            question, answer = make_captcha()
            request.session["login_captcha_question"] = question
            request.session["login_captcha_answer"] = answer
        else:
            question = request.session["login_captcha_question"]
    return required, question


def _render_login(request, error="", username="", expired=False):
    normalized = normalize_username(username or request.POST.get("username", ""))
    state = FailedLoginState.objects.filter(normalized_username=normalized).first() if normalized else None
    if state is None:
        state = FailedLoginState(failure_count=0, locked_until=None)
    now = timezone.now()
    if state.locked_until and state.locked_until <= now:
        state.failure_count = 0
        state.locked_until = None
        if state.pk:
            state.save(update_fields=["failure_count", "locked_until", "updated_at"])
    required, question = _captcha_context(request, state)
    remaining = max(0, int((state.locked_until - now).total_seconds())) if state.locked_until and state.locked_until > now else 0
    context = {
        "error": error,
        "username": username or request.POST.get("username", ""),
        "captcha_required": required,
        "captcha_question": question,
        "locked_remaining": remaining,
        "expired": expired,
    }
    response = render(request, "security/login.html", context)
    token = _device_token(request)
    return _set_device_cookie(response, request, token)


def _login_event(user, username, ip_address, device_hash, device_label, location_data, risk, blocked=False, reason=""):
    return LoginEvent.objects.create(
        user=user,
        username=username,
        ip_address=ip_address,
        device_hash=device_hash,
        device_label=device_label,
        location=location_data.get("location", "Unavailable"),
        country=location_data.get("country", ""),
        latitude=location_data.get("latitude"),
        longitude=location_data.get("longitude"),
        is_successful=False,
        is_blocked=blocked,
        risk_score=risk.get("score", 0),
        risk_level=risk.get("level", "low"),
        risk_reasons=risk.get("reasons", []),
        blocked_reason=reason,
    )


def _reset_failed_state(username):
    FailedLoginState.objects.filter(normalized_username=normalize_username(username)).delete()


def _register_device(user, device_hash, device_label, ip_address, location):
    device, created = TrustedDevice.objects.get_or_create(
        user=user,
        device_hash=device_hash,
        defaults={
            "label": device_label,
            "last_ip": ip_address,
            "last_location": location,
        },
    )
    if not created:
        device.label = device_label
        device.last_ip = ip_address
        device.last_location = location
        device.last_seen = timezone.now()
        device.save(update_fields=["label", "last_ip", "last_location", "last_seen"])
    return created


def _send_new_device_alert(user, event):
    details = (
        "A login to your account was completed from a device that has not been seen before.\n\n"
        "Was this you?\n\n"
        f"Date/time: {timezone.localtime(event.timestamp):%d %b %Y, %I:%M:%S %p %Z}\n"
        f"Device: {event.device_label or 'Unknown device'}\n"
        f"IP address: {event.ip_address or 'Unavailable'}\n"
        f"Approximate location: {event.location or 'Unavailable'}\n\n"
        "If this was not you, change your password and contact the administrator."
    )
    create_security_alert(
        kind="new_device",
        severity="warning",
        message=f"New device login for {user.username}: {event.device_label} from {event.location}.",
        username=user.username,
        ip_address=event.ip_address,
        email_subject="New device login - Was this you?",
        email_body=details,
        recipient=user.email,
    )


def _complete_successful_login(request, user, event, device_hash, device_label, ip_address, new_device):
    event.is_successful = True
    event.blocked_reason = ""
    event.save(update_fields=["is_successful", "blocked_reason"])
    _register_device(user, device_hash, device_label, ip_address, event.location)
    login(request, user)
    request.session["last_user_activity"] = timezone.now().timestamp()
    if new_device:
        _send_new_device_alert(user, event)


@require_http_methods(["GET", "POST"])
def login_view(request):
    if request.user.is_authenticated:
        return redirect("security:history")
    if request.method == "GET":
        return _render_login(request, expired=request.GET.get("expired") == "1")

    username_input = (request.POST.get("username") or "").strip()
    normalized = normalize_username(username_input)
    ip_address = get_client_ip(request)
    token = _device_token(request)
    device_hash = hash_device_token(token)
    device_label = get_device_label(request.META.get("HTTP_USER_AGENT", ""))

    # The decoy username is intercepted before checking whether it maps to a real user.
    if normalized and normalized == settings.HONEYPOT_USERNAME.casefold():
        create_security_alert(
            kind="honeypot",
            severity="critical",
            message=f"Honeypot administrator username was targeted from {ip_address or 'unknown IP'}.",
            username=username_input[:150],
            ip_address=ip_address,
            email_subject="RED ALERT: Honeypot account access attempt",
            email_body=(
                "A login attempt targeted the configured honeypot administrator account.\n\n"
                f"Username: {username_input}\nIP address: {ip_address or 'Unavailable'}\n"
                f"Time: {timezone.localtime():%d %b %Y, %I:%M:%S %p %Z}\n"
                f"Device: {device_label}\n\nNo access was granted."
            ),
            recipient=settings.ADMIN_ALERT_EMAIL,
        )
        risk = {"score": 100, "level": "high", "reasons": ["Honeypot username targeted"]}
        _login_event(None, username_input[:150], ip_address, device_hash, device_label, {"location": "Unavailable"}, risk, True, "Honeypot account is a decoy.")
        return _render_login(request, "Invalid username or password.", username_input)

    if not normalized:
        return _render_login(request, "Enter your username and password.", username_input)

    if ip_address and BlockedIP.objects.filter(ip_address=ip_address, is_active=True).exists():
        create_security_alert(
            kind="blocked_ip",
            severity="high",
            message=f"Login request rejected from blocked IP {ip_address}.",
            username=username_input[:150],
            ip_address=ip_address,
        )
        _login_event(None, username_input[:150], ip_address, device_hash, device_label, {"location": "Unavailable"}, {"score": 100, "level": "high", "reasons": ["Blocked IP"]}, True, "IP address is blocked.")
        return _render_login(request, "This login request could not be completed.", username_input)

    state, _ = FailedLoginState.objects.get_or_create(normalized_username=normalized)
    now = timezone.now()
    if state.locked_until and state.locked_until > now:
        return _render_login(request, "Account temporarily locked. Wait for the countdown to finish.", username_input)
    if state.locked_until and state.locked_until <= now:
        state.failure_count = 0
        state.locked_until = None
        state.save(update_fields=["failure_count", "locked_until", "updated_at"])

    if state.failure_count >= 3:
        expected = request.session.get("login_captcha_answer")
        supplied = (request.POST.get("captcha_answer") or "").strip()
        if not expected or not secrets.compare_digest(str(expected), supplied):
            request.session.pop("login_captcha_answer", None)
            request.session.pop("login_captcha_question", None)
            return _render_login(request, "CAPTCHA answer is incorrect. Solve the new challenge.", username_input)
        request.session.pop("login_captcha_answer", None)
        request.session.pop("login_captcha_question", None)

    candidate = User.objects.filter(username__iexact=username_input).first()
    auth_username = candidate.username if candidate else username_input
    authenticated_user = authenticate(request, username=auth_username, password=request.POST.get("password", ""))

    location_data = lookup_location(ip_address) if candidate else {"location": "Unavailable", "country": "", "latitude": None, "longitude": None}
    risk = calculate_risk(candidate, device_hash, location_data) if candidate else {"score": 0, "level": "low", "reasons": ["No matching account"]}

    if authenticated_user is None:
        _login_event(candidate, username_input[:150], ip_address, device_hash, device_label, location_data, risk, False, "Invalid credentials.")
        state.failure_count += 1
        if state.failure_count >= 5:
            state.locked_until = now + timedelta(minutes=5)
        state.save(update_fields=["failure_count", "locked_until", "updated_at"])
        return _render_login(request, "Invalid username or password.", username_input)

    _reset_failed_state(username_input)
    travel_reason = detect_impossible_travel(authenticated_user, location_data)
    event = _login_event(authenticated_user, authenticated_user.username, ip_address, device_hash, device_label, location_data, risk)

    if travel_reason:
        event.is_blocked = True
        event.blocked_reason = "Impossible travel detected. " + travel_reason
        event.save(update_fields=["is_blocked", "blocked_reason"])
        create_security_alert(
            kind="impossible_travel",
            severity="critical",
            message=f"Impossible travel blocked for {authenticated_user.username}. {travel_reason}",
            username=authenticated_user.username,
            ip_address=ip_address,
            email_subject="Security alert: suspicious impossible travel login blocked",
            email_body=(
                "A login was blocked because the location and time difference were geographically implausible.\n\n"
                f"User: {authenticated_user.username}\nCurrent IP: {ip_address or 'Unavailable'}\n"
                f"Current location: {location_data.get('location', 'Unavailable')}\n"
                f"Details: {travel_reason}\n"
            ),
            recipient=settings.ADMIN_ALERT_EMAIL,
        )
        return _render_login(request, "This login was blocked due to suspicious location activity.", username_input)

    if risk["level"] == "high":
        if not authenticated_user.email:
            event.blocked_reason = "High-risk login requires OTP, but the account has no registered email address."
            event.save(update_fields=["blocked_reason"])
            create_security_alert("high_risk", "critical", event.blocked_reason, authenticated_user.username, ip_address)
            return _render_login(request, "High-risk login requires a registered email address for OTP verification.", username_input)

        code = create_otp_code()
        challenge = OTPChallenge.objects.create(
            user=authenticated_user,
            code_hash=hash_otp(code),
            context={
                "event_id": event.pk,
                "device_hash": device_hash,
                "device_label": device_label,
                "ip_address": ip_address,
                "new_device": risk["new_device"],
            },
            expires_at=now + timedelta(minutes=settings.OTP_EXPIRY_MINUTES),
        )
        event.blocked_reason = "Awaiting OTP verification"
        event.save(update_fields=["blocked_reason"])
        from django.core.mail import send_mail
        try:
            if not settings.EMAIL_HOST_USER or not settings.EMAIL_HOST_PASSWORD:
                raise RuntimeError("Gmail SMTP credentials are not configured.")
            sent = send_mail(
                "Your login verification code",
                f"Your one-time verification code is {code}. It expires in {settings.OTP_EXPIRY_MINUTES} minutes. Do not share this code with anyone.",
                settings.DEFAULT_FROM_EMAIL,
                [authenticated_user.email],
                fail_silently=False,
            )
            if sent != 1:
                raise RuntimeError("SMTP backend did not confirm message acceptance.")
        except Exception as exc:
            challenge.delete()
            event.blocked_reason = "OTP email could not be sent; login was not completed."
            event.save(update_fields=["blocked_reason"])
            SecurityAlert.objects.create(
                kind="high_risk",
                severity="critical",
                message=f"High-risk login for {authenticated_user.username}; OTP email could not be sent.",
                username=authenticated_user.username,
                ip_address=ip_address,
                email_status="failed",
                email_error=f"{type(exc).__name__}: {str(exc)[:350]}",
            )
            return _render_login(request, "We could not send your OTP. Login has not been completed. Check email configuration.", username_input)

        SecurityAlert.objects.create(
            kind="high_risk",
            severity="warning",
            message=f"High-risk login for {authenticated_user.username} requires email OTP. Verification email accepted by the configured SMTP backend.",
            username=authenticated_user.username,
            ip_address=ip_address,
            email_status="sent",
        )
        request.session["pending_otp_challenge_id"] = challenge.pk
        response = redirect("security:verify_otp")
        return _set_device_cookie(response, request, token)

    _complete_successful_login(request, authenticated_user, event, device_hash, device_label, ip_address, risk["new_device"])
    response = redirect("security:history")
    return _set_device_cookie(response, request, token)


@require_http_methods(["GET", "POST"])
def verify_otp_view(request):
    if request.user.is_authenticated:
        return redirect("security:history")
    challenge_id = request.session.get("pending_otp_challenge_id")
    challenge = OTPChallenge.objects.filter(pk=challenge_id, consumed_at__isnull=True).select_related("user").first()
    if not challenge:
        request.session.pop("pending_otp_challenge_id", None)
        logout(request)
        return redirect("security:login")

    context = challenge.context
    current_ip = get_client_ip(request)
    current_device = hash_device_token(request.COOKIES.get("auth_device_id", ""))
    if current_ip != context.get("ip_address") or current_device != context.get("device_hash"):
        challenge.expires_at = timezone.now()
        challenge.save(update_fields=["expires_at"])
        LoginEvent.objects.filter(pk=context.get("event_id")).update(is_blocked=True, blocked_reason="OTP verification was attempted from a different IP address or device.")
        logout(request)
        return redirect("security:login")

    if challenge.is_expired or challenge.attempts >= settings.OTP_MAX_ATTEMPTS:
        challenge.expires_at = timezone.now()
        challenge.save(update_fields=["expires_at"])
        LoginEvent.objects.filter(pk=context.get("event_id")).update(is_blocked=True, blocked_reason="OTP expired or verification-attempt limit was reached.")
        messages.error(request, "The verification code has expired or the attempt limit was reached. Start again.")
        logout(request)
        return redirect("security:login")

    if request.method == "POST":
        challenge.attempts += 1
        supplied = (request.POST.get("otp") or "").strip()
        if not verify_otp(supplied, challenge.code_hash):
            challenge.save(update_fields=["attempts"])
            return render(request, "security/otp.html", {"error": "Incorrect verification code.", "expires_at": challenge.expires_at})

        challenge.consumed_at = timezone.now()
        challenge.save(update_fields=["attempts", "consumed_at"])
        event = get_object_or_404(LoginEvent, pk=context.get("event_id"), user=challenge.user)
        _complete_successful_login(
            request,
            challenge.user,
            event,
            context["device_hash"],
            context["device_label"],
            context.get("ip_address"),
            bool(context.get("new_device")),
        )
        request.session.pop("pending_otp_challenge_id", None)
        return redirect("security:history")

    return render(request, "security/otp.html", {"expires_at": challenge.expires_at})


@login_required
def login_history(request):
    events = LoginEvent.objects.filter(user=request.user, is_successful=True).order_by("-timestamp")[:100]
    return render(request, "security/history.html", {"events": events})


@require_POST
@login_required
def activity_ping(request):
    request.session["last_user_activity"] = timezone.now().timestamp()
    return JsonResponse({"ok": True})


@require_POST
@login_required
def logout_view(request):
    logout(request)
    return redirect("security:login")


def _is_staff(user):
    return user.is_authenticated and user.is_staff


def _seven_day_failed_counts():
    today = timezone.localdate()
    zone = ZoneInfo(settings.TIME_ZONE)
    rows = []
    for offset in range(6, -1, -1):
        day = today - timedelta(days=offset)
        start = timezone.make_aware(datetime.combine(day, time.min), zone)
        end = start + timedelta(days=1)
        count = LoginEvent.objects.filter(is_successful=False, timestamp__gte=start, timestamp__lt=end).exclude(blocked_reason="Awaiting OTP verification").count()
        rows.append({"date": day.strftime("%d %b"), "count": count})
    return rows


@user_passes_test(_is_staff, login_url="security:login")
def admin_dashboard(request):
    now = timezone.now()
    context = {
        "events": LoginEvent.objects.all()[:20],
        "alerts": SecurityAlert.objects.all()[:20],
        "blocked_users": FailedLoginState.objects.filter(locked_until__gt=now).order_by("-locked_until"),
        "blocked_ips": BlockedIP.objects.filter(is_active=True).order_by("-created_at"),
        "failed_counts": _seven_day_failed_counts(),
        "failed_total": LoginEvent.objects.filter(is_successful=False).exclude(blocked_reason="Awaiting OTP verification").count(),
        "blocked_total": LoginEvent.objects.filter(is_blocked=True).count(),
    }
    return render(request, "security/admin_dashboard.html", context)


@user_passes_test(_is_staff, login_url="security:login")
def admin_live_data(request):
    events = LoginEvent.objects.all()[:15]
    alerts = SecurityAlert.objects.all()[:10]
    return JsonResponse({
        "events": [{
            "time": timezone.localtime(event.timestamp).strftime("%d %b %H:%M:%S"),
            "username": event.username,
            "ip": event.ip_address or "Unavailable",
            "location": event.location or "Unavailable",
            "successful": event.is_successful,
            "blocked": event.is_blocked,
            "risk": event.risk_level,
            "reason": event.blocked_reason,
        } for event in events],
        "alerts": [{
            "time": timezone.localtime(alert.created_at).strftime("%d %b %H:%M:%S"),
            "severity": alert.severity,
            "kind": alert.get_kind_display(),
            "message": alert.message,
            "email_status": alert.email_status,
        } for alert in alerts],
        "failed_counts": _seven_day_failed_counts(),
    })


@require_POST
@user_passes_test(_is_staff, login_url="security:login")
def block_ip_view(request):
    value = (request.POST.get("ip_address") or "").strip()
    reason = (request.POST.get("reason") or "Blocked by administrator")[:240]
    try:
        normalized_ip = str(ipaddress.ip_address(value))
    except ValueError:
        messages.error(request, "Enter a valid IP address.")
        return redirect("security:admin_dashboard")
    BlockedIP.objects.update_or_create(
        ip_address=normalized_ip,
        defaults={"reason": reason, "created_by": request.user, "is_active": True},
    )
    messages.success(request, f"IP address {normalized_ip} has been blocked.")
    return redirect("security:admin_dashboard")
