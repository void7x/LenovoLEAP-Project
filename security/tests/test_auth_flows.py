import re
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from security.models import BlockedIP, FailedLoginState, LoginEvent, OTPChallenge, SecurityAlert

User = get_user_model()


class LoginFlowTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username="sahil", password="Correct-Pass-123", email="sahil@example.test"
        )
        self.login_url = reverse("security:login")

    def test_login_page_sets_device_cookie(self):
        response = self.client.get(self.login_url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("auth_device_id", response.cookies)
        self.assertTrue(response.cookies["auth_device_id"]["httponly"])

    def test_three_failed_passwords_trigger_captcha(self):
        self.client.get(self.login_url)
        for attempt in range(3):
            response = self.client.post(self.login_url, {"username": "sahil", "password": "wrong"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "CAPTCHA verification")
        self.assertContains(response, "Solve:")
        self.assertEqual(FailedLoginState.objects.get(normalized_username="sahil").failure_count, 3)

    def test_five_failed_passwords_lock_username_for_five_minutes(self):
        self.client.get(self.login_url)
        for attempt in range(5):
            session = self.client.session
            payload = {"username": "sahil", "password": "wrong"}
            if attempt >= 3:
                payload["captcha_answer"] = session["login_captcha_answer"]
            self.client.post(self.login_url, payload)
        state = FailedLoginState.objects.get(normalized_username="sahil")
        self.assertEqual(state.failure_count, 5)
        self.assertIsNotNone(state.locked_until)
        delta = state.locked_until - timezone.now()
        self.assertGreater(delta.total_seconds(), 295)
        self.assertLessEqual(delta.total_seconds(), 300)
        response = self.client.post(self.login_url, {"username": "sahil", "password": "Correct-Pass-123"})
        self.assertContains(response, "temporarily locked")

    def test_wrong_captcha_does_not_attempt_password(self):
        self.client.get(self.login_url)
        for _ in range(3):
            self.client.post(self.login_url, {"username": "sahil", "password": "wrong"})
        before = FailedLoginState.objects.get(normalized_username="sahil").failure_count
        response = self.client.post(self.login_url, {"username": "sahil", "password": "Correct-Pass-123", "captcha_answer": "wrong"})
        after = FailedLoginState.objects.get(normalized_username="sahil").failure_count
        self.assertEqual(before, after)
        self.assertContains(response, "CAPTCHA answer is incorrect")

    def test_valid_password_records_login_and_device(self):
        self.client.get(self.login_url)
        response = self.client.post(self.login_url, {"username": "sahil", "password": "Correct-Pass-123"})
        self.assertRedirects(response, reverse("security:history"))
        self.assertTrue(LoginEvent.objects.filter(user=self.user, is_successful=True).exists())
        self.assertTrue(self.user.trusted_devices.exists())
        self.assertTrue(SecurityAlert.objects.filter(kind="new_device", username="sahil").exists())

    @override_settings(HONEYPOT_USERNAME="decoy_admin", ADMIN_ALERT_EMAIL="admin@example.test")
    def test_honeypot_attempt_creates_critical_alert_and_never_logs_in(self):
        response = self.client.post(self.login_url, {"username": "decoy_admin", "password": "anything"})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(self.client.session.get("_auth_user_id"))
        alert = SecurityAlert.objects.get(kind="honeypot")
        self.assertEqual(alert.severity, "critical")
        self.assertTrue(LoginEvent.objects.filter(is_blocked=True, username="decoy_admin").exists())

    def test_blocked_ip_is_rejected(self):
        BlockedIP.objects.create(ip_address="127.0.0.1", reason="test")
        response = self.client.post(self.login_url, {"username": "sahil", "password": "Correct-Pass-123"})
        self.assertContains(response, "could not be completed")
        self.assertTrue(LoginEvent.objects.filter(is_blocked=True, blocked_reason="IP address is blocked.").exists())

    def test_user_only_sees_own_successful_login_records(self):
        other = User.objects.create_user(username="other", password="Another-Pass-123")
        LoginEvent.objects.create(user=self.user, username="sahil", is_successful=True, location="Kalyan")
        LoginEvent.objects.create(user=other, username="other", is_successful=True, location="Delhi")
        self.client.force_login(self.user)
        response = self.client.get(reverse("security:history"))
        self.assertContains(response, "Kalyan")
        self.assertNotContains(response, "Delhi")

    def test_staff_dashboard_is_restricted(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse("security:admin_dashboard"))
        self.assertEqual(response.status_code, 302)

    @patch("security.views.detect_impossible_travel", return_value="Travel of 1170 km in 5.0 minutes exceeds the configured travel-speed threshold.")
    @patch("security.views.lookup_location", return_value={"location": "Delhi, India", "country": "India", "latitude": 28.6139, "longitude": 77.2090})
    def test_impossible_travel_blocks_valid_password_login(self, location_mock, travel_mock):
        self.client.get(self.login_url)
        response = self.client.post(self.login_url, {"username": "sahil", "password": "Correct-Pass-123"})
        self.assertContains(response, "blocked due to suspicious location activity")
        event = LoginEvent.objects.filter(user=self.user).latest("timestamp")
        self.assertTrue(event.is_blocked)
        self.assertFalse(event.is_successful)
        self.assertTrue(SecurityAlert.objects.filter(kind="impossible_travel", severity="critical").exists())

    def test_admin_can_block_ip(self):
        staff = User.objects.create_superuser(username="admin", password="Admin-Password-123", email="admin@example.test")
        self.client.force_login(staff)
        response = self.client.post(reverse("security:block_ip"), {"ip_address": "203.0.113.7", "reason": "Repeated attempts"})
        self.assertRedirects(response, reverse("security:admin_dashboard"))
        self.assertTrue(BlockedIP.objects.filter(ip_address="203.0.113.7", is_active=True).exists())

    def test_session_idle_timeout_redirects_after_two_minutes(self):
        self.client.force_login(self.user)
        session = self.client.session
        session["last_user_activity"] = timezone.now().timestamp() - 121
        session.save()
        response = self.client.get(reverse("security:history"))
        self.assertEqual(response.status_code, 302)
        self.assertIn("expired=1", response.url)

    def test_otp_expired_code_cannot_create_authenticated_session(self):
        from datetime import timedelta
        from security.services import hash_device_token, hash_otp
        from security.models import LoginEvent
        self.client.get(self.login_url)
        token = self.client.cookies["auth_device_id"].value
        event = LoginEvent.objects.create(user=self.user, username=self.user.username, risk_score=100, risk_level="high")
        challenge = OTPChallenge.objects.create(
            user=self.user,
            code_hash=hash_otp("123456"),
            context={"event_id": event.pk, "device_hash": hash_device_token(token), "device_label": "Test", "ip_address": "127.0.0.1", "new_device": False},
            expires_at=timezone.now() - timedelta(seconds=1),
        )
        session = self.client.session
        session["pending_otp_challenge_id"] = challenge.pk
        session.save()
        response = self.client.post(reverse("security:verify_otp"), {"otp": "123456"})
        self.assertRedirects(response, reverse("security:login"))
        self.assertFalse(self.client.session.get("_auth_user_id"))
        self.assertIsNotNone(OTPChallenge.objects.get(pk=challenge.pk).expires_at)

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        EMAIL_HOST_USER="sender@example.test",
        EMAIL_HOST_PASSWORD="test-app-password",
        DEFAULT_FROM_EMAIL="sender@example.test",
        OTP_EXPIRY_MINUTES=5,
    )
    @patch("security.views.calculate_risk")
    @patch("security.views.detect_impossible_travel", return_value=None)
    @patch("security.views.lookup_location", return_value={"location": "Unavailable", "country": "", "latitude": None, "longitude": None})
    @patch("django.core.mail.send_mail", return_value=1)
    def test_high_risk_login_requires_email_otp_before_session(self, send_mock, location_mock, travel_mock, risk_mock):
        risk_mock.return_value = {"score": 100, "level": "high", "reasons": ["New device", "New location", "Night-time login"], "new_device": True}
        self.client.get(self.login_url)
        response = self.client.post(self.login_url, {"username": "sahil", "password": "Correct-Pass-123"})
        self.assertRedirects(response, reverse("security:verify_otp"))
        self.assertFalse(self.client.session.get("_auth_user_id"))
        self.assertEqual(OTPChallenge.objects.count(), 1)
        body = send_mock.call_args_list[0].args[1]
        otp = re.search(r"code is (\d{6})", body).group(1)
        verify_response = self.client.post(reverse("security:verify_otp"), {"otp": otp})
        self.assertRedirects(verify_response, reverse("security:history"))
        self.assertTrue(self.client.session.get("_auth_user_id"))
        self.assertTrue(LoginEvent.objects.filter(user=self.user, is_successful=True, risk_score=100).exists())
        self.assertIsNotNone(OTPChallenge.objects.first().consumed_at)
