from django.urls import path

from .views.email_change import EmailChangeConfirmView, EmailChangeView
from .views.google_login import GoogleCallbackView, GoogleLoginView
from .views.login import CsrfView, GuestLoginView, LoginView, LogoutView
from .views.me import MeView
from .views.password_reset import (
    PasswordResetCheckView,
    PasswordResetConfirmView,
    PasswordResetRequestView,
)
from .views.sign_up import SignUpCheckView, SignUpView, VerifyEmailView

app_name = "users"

urlpatterns = [
    path("me/", MeView.as_view(), name="me"),
    path("me/email/", EmailChangeView.as_view(), name="email-change"),
    path("me/email/confirm/", EmailChangeConfirmView.as_view(), name="email-change-confirm"),
    path("auth/csrf/", CsrfView.as_view(), name="csrf"),
    path("auth/login/", LoginView.as_view(), name="login"),
    path("auth/guest-login/", GuestLoginView.as_view(), name="guest-login"),
    path("auth/google/", GoogleLoginView.as_view(), name="google-login"),
    path("auth/google/callback/", GoogleCallbackView.as_view(), name="google-callback"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),
    path("auth/sign-up/", SignUpView.as_view(), name="sign-up"),
    path("auth/sign-up/check/", SignUpCheckView.as_view(), name="sign-up-check"),
    path("auth/verify-email/", VerifyEmailView.as_view(), name="verify-email"),
    path("auth/password-reset/", PasswordResetRequestView.as_view(), name="password-reset"),
    path(
        "auth/password-reset/check/",
        PasswordResetCheckView.as_view(),
        name="password-reset-check",
    ),
    path(
        "auth/password-reset/confirm/",
        PasswordResetConfirmView.as_view(),
        name="password-reset-confirm",
    ),
]
