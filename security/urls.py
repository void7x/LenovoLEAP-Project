from django.urls import path
from . import views

app_name = "security"
urlpatterns = [
    path("", views.login_view, name="login"),
    path("verify-otp/", views.verify_otp_view, name="verify_otp"),
    path("history/", views.login_history, name="history"),
    path("activity/", views.activity_ping, name="activity"),
    path("logout/", views.logout_view, name="logout"),
    path("security-admin/", views.admin_dashboard, name="admin_dashboard"),
    path("security/admin/live/", views.admin_live_data, name="admin_live_data"),
    path("security-admin/block-ip/", views.block_ip_view, name="block_ip"),
]
