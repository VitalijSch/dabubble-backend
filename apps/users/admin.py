from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.utils.translation import gettext_lazy as _

from .forms import UserChangeAdminForm, UserCreationAdminForm
from .models import User


@admin.register(User)
class UserAdmin(BaseUserAdmin[User]):
    form = UserChangeAdminForm
    add_form = UserCreationAdminForm

    ordering = ("email",)
    list_display = (
        "contact_email",
        "full_name",
        "is_staff",
        "is_active",
        "is_guest",
        "is_demo",
        "email_verified_at",
    )
    list_filter = ("is_staff", "is_superuser", "is_active", "is_guest", "is_demo", "groups")
    search_fields = ("email", "google_email", "full_name")

    fieldsets = (
        (None, {"fields": ("email", "pending_email", "password")}),
        (_("Personal info"), {"fields": ("full_name", "avatar", "default_avatar")}),
        (
            _("Permissions"),
            {
                "fields": (
                    "is_active",
                    "is_guest",
                    "is_demo",
                    "is_staff",
                    "is_superuser",
                    "groups",
                    "user_permissions",
                )
            },
        ),
        ("Google", {"fields": ("google_sub", "google_email", "google_picture_url")}),
        (_("Important dates"), {"fields": ("last_login", "date_joined", "email_verified_at")}),
        (
            _("Privacy policy"),
            {"fields": ("privacy_policy_accepted_at", "privacy_policy_version")},
        ),
    )
    readonly_fields = (
        "pending_email",
        "is_guest",
        "privacy_policy_accepted_at",
        "privacy_policy_version",
        "google_sub",
        "google_email",
        "google_picture_url",
    )
    add_fieldsets = (
        (
            None,
            {
                "classes": ("wide",),
                "fields": (
                    "email",
                    "full_name",
                    "default_avatar",
                    "usable_password",
                    "password1",
                    "password2",
                ),
            },
        ),
    )
