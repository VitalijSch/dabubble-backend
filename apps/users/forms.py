from django import forms
from django.contrib.auth.forms import AdminUserCreationForm, UserChangeForm

from .models import EMAIL_MAX_LENGTH, User


class UserCreationAdminForm(AdminUserCreationForm[User]):
    email = forms.EmailField(max_length=EMAIL_MAX_LENGTH)

    class Meta:
        model = User
        fields = ("email", "full_name", "default_avatar")


class UserChangeAdminForm(UserChangeForm[User]):
    class Meta:
        model = User
        fields = "__all__"
