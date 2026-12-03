from django.contrib.auth.hashers import is_password_usable
from django.db import migrations

PLACEHOLDER_AVATAR = "avatar_0"


def separate_google_accounts(apps, schema_editor):
    User = apps.get_model("users", "User")
    for user in User.objects.exclude(google_sub=""):
        if is_password_usable(user.password):
            unlink_email_account(user)
        else:
            move_email_to_google_email(user)


def unlink_email_account(user):
    user.google_sub = ""
    if user.google_picture_url:
        user.google_picture_url = ""
        user.default_avatar = PLACEHOLDER_AVATAR
    user.save(update_fields=["google_sub", "google_picture_url", "default_avatar"])


def move_email_to_google_email(user):
    user.google_email = user.email
    user.email = None
    user.save(update_fields=["google_email", "email"])


def move_google_email_back_to_email(apps, schema_editor):
    User = apps.get_model("users", "User")
    for user in User.objects.exclude(google_sub=""):
        user.email = user.google_email
        user.google_email = ""
        user.save(update_fields=["email", "google_email"])


class Migration(migrations.Migration):

    dependencies = [
        ("users", "0008_user_google_email"),
    ]

    operations = [
        migrations.RunPython(separate_google_accounts, move_google_email_back_to_email),
    ]
