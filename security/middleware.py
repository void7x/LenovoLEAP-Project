from django.conf import settings
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone


class SessionIdleTimeoutMiddleware:
    """Expire authenticated sessions after configured user inactivity.

    Background dashboard polling does not count as user activity. The browser
    posts to the activity endpoint after real keyboard/pointer/touch input.
    Normal page navigation and form submissions also count as activity.
    """
    BACKGROUND_PREFIXES = ("/security/admin/live/",)
    ACTIVITY_PATH = "/security/activity/"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            now_ts = timezone.now().timestamp()
            last_activity = request.session.get("last_user_activity")
            if last_activity is not None and now_ts - float(last_activity) >= settings.SESSION_IDLE_TIMEOUT_SECONDS:
                logout(request)
                response = redirect(reverse("security:login") + "?expired=1")
                return response

            is_background = any(request.path.startswith(prefix) for prefix in self.BACKGROUND_PREFIXES)
            if not is_background and request.path != self.ACTIVITY_PATH and request.method not in {"HEAD", "OPTIONS"}:
                request.session["last_user_activity"] = now_ts

        response = self.get_response(request)
        return response
