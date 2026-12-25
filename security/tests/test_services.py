from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from security.models import LoginEvent, TrustedDevice
from security.services import (
    calculate_risk,
    detect_impossible_travel,
    get_device_label,
    haversine_km,
    hash_device_token,
    hash_otp,
    verify_otp,
)

User = get_user_model()


class RiskScoringTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="sahil", password="Correct-Pass-123", email="sahil@example.test")
        self.device_hash = hash_device_token("browser-device-token")

    @override_settings(NIGHT_TIME_START="22:00", NIGHT_TIME_END="06:00", HIGH_RISK_THRESHOLD=80)
    def test_first_seen_device_and_night_is_medium_without_known_new_location(self):
        from datetime import datetime
        from zoneinfo import ZoneInfo
        moment = datetime(2026, 12, 17, 23, 0, tzinfo=ZoneInfo("Asia/Kolkata"))
        risk = calculate_risk(self.user, self.device_hash, {"location": "Kalyan"}, moment)
        self.assertEqual(risk["score"], 65)
        self.assertEqual(risk["level"], "medium")
        self.assertTrue(risk["new_device"])

    @override_settings(NIGHT_TIME_START="22:00", NIGHT_TIME_END="06:00", HIGH_RISK_THRESHOLD=80)
    def test_three_indicators_produce_high_risk_score_100(self):
        from datetime import datetime
        from zoneinfo import ZoneInfo
        TrustedDevice.objects.create(user=self.user, device_hash=self.device_hash, label="Known device")
        LoginEvent.objects.create(
            user=self.user, username=self.user.username, is_successful=True,
            location="Kalyan, Maharashtra, India", latitude=19.2437, longitude=73.1355,
            timestamp=timezone.now() - timedelta(days=1),
        )
        risk = calculate_risk(
            self.user,
            hash_device_token("new-device"),
            {"location": "Delhi, India", "country": "India", "latitude": 28.6139, "longitude": 77.2090},
            datetime(2026, 12, 17, 23, 0, tzinfo=ZoneInfo("Asia/Kolkata")),
        )
        self.assertEqual(risk["score"], 100)
        self.assertEqual(risk["level"], "high")
        self.assertCountEqual(risk["reasons"], ["New device", "New location", "Night-time login"])


class ImpossibleTravelTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="traveluser", password="Correct-Pass-123")

    def test_haversine_kalyan_to_delhi_distance_is_over_1000_km(self):
        distance = haversine_km(19.2437, 73.1355, 28.6139, 77.2090)
        self.assertGreater(distance, 1000)
        self.assertLess(distance, 1500)

    @override_settings(IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH=900)
    def test_kalyan_to_delhi_in_five_minutes_is_impossible(self):
        previous_time = timezone.now() - timedelta(minutes=5)
        LoginEvent.objects.create(
            user=self.user, username=self.user.username, is_successful=True,
            location="Kalyan, Maharashtra, India", latitude=19.2437, longitude=73.1355,
            timestamp=previous_time,
        )
        reason = detect_impossible_travel(
            self.user,
            {"location": "Delhi, India", "latitude": 28.6139, "longitude": 77.2090},
            timezone.now(),
        )
        self.assertIsNotNone(reason)
        self.assertIn("exceeds", reason)

    def test_location_unavailable_does_not_invent_travel_result(self):
        self.assertIsNone(detect_impossible_travel(self.user, {"location": "Unavailable", "latitude": None, "longitude": None}))


class OTPAndDeviceTests(TestCase):
    def test_otp_is_hashed_and_verified(self):
        stored = hash_otp("482910")
        self.assertNotEqual(stored, "482910")
        self.assertTrue(verify_otp("482910", stored))
        self.assertFalse(verify_otp("000000", stored))

    def test_user_agent_label(self):
        label = get_device_label("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36")
        self.assertEqual(label, "Chrome on Windows")

    def test_device_tokens_are_hashed(self):
        self.assertNotEqual(hash_device_token("device-secret"), "device-secret")
        self.assertEqual(hash_device_token("same-token"), hash_device_token("same-token"))
