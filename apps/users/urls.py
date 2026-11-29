from django.urls import path

from .views import MeView, SignUpCheckView, SignUpView, VerifyEmailView

app_name = "users"

urlpatterns = [
    path("me/", MeView.as_view(), name="me"),
    path("auth/sign-up/", SignUpView.as_view(), name="sign-up"),
    path("auth/sign-up/check/", SignUpCheckView.as_view(), name="sign-up-check"),
    path("auth/verify-email/", VerifyEmailView.as_view(), name="verify-email"),
]
