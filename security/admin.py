from django.contrib import admin
from .models import BlockedIP, FailedLoginState, LoginEvent, OTPChallenge, SecurityAlert, TrustedDevice

@admin.register(LoginEvent)
class LoginEventAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "username", "ip_address", "location", "is_successful", "is_blocked", "risk_score", "risk_level")
    list_filter = ("is_successful", "is_blocked", "risk_level")
    search_fields = ("username", "ip_address", "location")
    readonly_fields = [field.name for field in LoginEvent._meta.fields]

@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ("created_at", "severity", "kind", "username", "ip_address", "email_status")
    list_filter = ("severity", "kind", "email_status")
    search_fields = ("username", "message", "ip_address")
    readonly_fields = [field.name for field in SecurityAlert._meta.fields]

@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "is_active", "created_at", "created_by")
    list_filter = ("is_active",)

@admin.register(FailedLoginState)
class FailedLoginStateAdmin(admin.ModelAdmin):
    list_display = ("normalized_username", "failure_count", "locked_until", "updated_at")
    search_fields = ("normalized_username",)

@admin.register(TrustedDevice)
class TrustedDeviceAdmin(admin.ModelAdmin):
    list_display = ("user", "label", "first_seen", "last_seen", "last_ip", "last_location")
    search_fields = ("user__username", "label", "last_ip")

@admin.register(OTPChallenge)
class OTPChallengeAdmin(admin.ModelAdmin):
    list_display = ("user", "created_at", "expires_at", "attempts", "consumed_at")
    readonly_fields = [field.name for field in OTPChallenge._meta.fields]
