from django.urls import path

from .views.login import CsrfView, GuestLoginView, LoginView, LogoutView
from .views.me import MeView
from .views.sign_up import SignUpCheckView, SignUpView, VerifyEmailView

app_name = "users"

urlpatterns = [
    path("me/", MeView.as_view(), name="me"),
    path("auth/csrf/", CsrfView.as_view(), name="csrf"),
    path("auth/login/", LoginView.as_view(), name="login"),
    path("auth/guest-login/", GuestLoginView.as_view(), name="guest-login"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),
    path("auth/sign-up/", SignUpView.as_view(), name="sign-up"),
    path("auth/sign-up/check/", SignUpCheckView.as_view(), name="sign-up-check"),
    path("auth/verify-email/", VerifyEmailView.as_view(), name="verify-email"),
]
