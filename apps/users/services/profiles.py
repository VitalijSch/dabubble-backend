from dataclasses import dataclass

from django.core.files.uploadedfile import UploadedFile
from django.db import transaction

from apps.users.models import User
from apps.users.selectors import can_edit_profile


class ProfileNotEditableError(Exception):
    pass


@dataclass(frozen=True)
class ProfileChange:
    full_name: str | None = None
    avatar: UploadedFile[bytes] | None = None
    default_avatar: str = ""


def change_profile(user: User, change: ProfileChange) -> None:
    check_profile_is_editable(user)
    replaced_avatar = replaced_avatar_of(user, change)
    changed_fields = profile_fields(change)
    for field, new_value in changed_fields.items():
        setattr(user, field, new_value)
    user.save(update_fields=list(changed_fields))
    if replaced_avatar:
        delete_from_storage_after_commit(user, replaced_avatar)


def check_profile_is_editable(user: User) -> None:
    if not can_edit_profile(user):
        raise ProfileNotEditableError(f"User {user.pk} is a guest or a Google account.")


def replaced_avatar_of(user: User, change: ProfileChange) -> str:
    if not avatar_fields(change):
        return ""
    return str(user.avatar.name or "")


def profile_fields(change: ProfileChange) -> dict[str, object]:
    name_field: dict[str, object] = {}
    if change.full_name is not None:
        name_field["full_name"] = change.full_name
    return name_field | avatar_fields(change)


def avatar_fields(change: ProfileChange) -> dict[str, object]:
    if change.avatar:
        return {"avatar": change.avatar, "default_avatar": ""}
    if change.default_avatar:
        return {"avatar": "", "default_avatar": change.default_avatar}
    return {}


def delete_from_storage_after_commit(user: User, stored_name: str) -> None:
    storage = user.avatar.storage
    transaction.on_commit(lambda: storage.delete(stored_name))
