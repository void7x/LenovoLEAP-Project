from django.conf import settings
from django.db import models
from django.utils import timezone


class FailedLoginState(models.Model):
    """Failed attempts are tracked per normalized username, including unknown names."""
    normalized_username = models.CharField(max_length=150, unique=True)
    failure_count = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def is_locked(self):
        return bool(self.locked_until and self.locked_until > timezone.now())

    def __str__(self):
        return self.normalized_username


class TrustedDevice(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="trusted_devices")
    device_hash = models.CharField(max_length=64)
    label = models.CharField(max_length=160, blank=True)
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    last_ip = models.GenericIPAddressField(null=True, blank=True)
    last_location = models.CharField(max_length=160, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "device_hash"], name="unique_user_trusted_device")]
        ordering = ["-last_seen"]

    def __str__(self):
        return f"{self.user} - {self.label or 'Unknown device'}"


class LoginEvent(models.Model):
    RISK_LEVELS = [("low", "Low"), ("medium", "Medium"), ("high", "High")]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="security_login_events")
    username = models.CharField(max_length=150)
    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    device_hash = models.CharField(max_length=64, blank=True)
    device_label = models.CharField(max_length=160, blank=True)
    location = models.CharField(max_length=160, blank=True)
    country = models.CharField(max_length=100, blank=True)
    latitude = models.FloatField(null=True, blank=True)
    longitude = models.FloatField(null=True, blank=True)
    is_successful = models.BooleanField(default=False)
    is_blocked = models.BooleanField(default=False)
    risk_score = models.PositiveSmallIntegerField(default=0)
    risk_level = models.CharField(max_length=10, choices=RISK_LEVELS, default="low")
    risk_reasons = models.JSONField(default=list, blank=True)
    blocked_reason = models.CharField(max_length=240, blank=True)

    class Meta:
        ordering = ["-timestamp"]

    def __str__(self):
        status = "success" if self.is_successful else "failed"
        return f"{self.username} - {status} - {self.timestamp:%Y-%m-%d %H:%M}"


class BlockedIP(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.CharField(max_length=240, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"

    def __str__(self):
        return str(self.ip_address)


class SecurityAlert(models.Model):
    KINDS = [
        ("honeypot", "Honeypot account access"),
        ("impossible_travel", "Impossible travel"),
        ("new_device", "New device login"),
        ("blocked_ip", "Blocked IP attempt"),
        ("high_risk", "High-risk login"),
    ]
    EMAIL_STATES = [("sent", "Sent"), ("failed", "Failed"), ("not_configured", "Not configured"), ("not_required", "Not required")]

    kind = models.CharField(max_length=32, choices=KINDS)
    severity = models.CharField(max_length=12, default="warning")
    message = models.CharField(max_length=500)
    username = models.CharField(max_length=150, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    email_status = models.CharField(max_length=20, choices=EMAIL_STATES, default="not_required")
    email_error = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.get_kind_display()} - {self.created_at:%Y-%m-%d %H:%M}"


class OTPChallenge(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="security_otp_challenges")
    code_hash = models.CharField(max_length=256)
    context = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    @property
    def is_expired(self):
        return timezone.now() >= self.expires_at

    @property
    def is_consumed(self):
        return self.consumed_at is not None

    def __str__(self):
        return f"OTP for {self.user} created {self.created_at:%Y-%m-%d %H:%M}"
