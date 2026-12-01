from .models import User
from .tokens import UnusableLinkError, password_reset_token, user_with_uid


def is_deactivated(member: User) -> bool:
    return not member.is_active and member.email_verified_at is not None


def is_unfinished_sign_up(member: User) -> bool:
    return not member.is_active and member.email_verified_at is None


def user_for_password_reset_link(*, uid: str, token: str) -> User:
    user = user_with_uid(uid)
    if not password_reset_token.check_token(user, token):
        raise UnusableLinkError
    return user
