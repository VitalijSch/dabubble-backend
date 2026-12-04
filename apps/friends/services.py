from django.db.models import F

from apps.friends.models import Friendship
from apps.users.models import User

EMAIL_ACCOUNTS_FIRST = F("email").asc(nulls_last=True)


class NoAccountToInviteError(Exception):
    pass


class InvitingYourselfError(Exception):
    pass


def invite_friend(inviter: User, email: str) -> Friendship:
    invitee = account_to_invite(email)
    if invitee == inviter:
        raise InvitingYourselfError
    return Friendship.objects.create(inviter=inviter, invitee=invitee)


def account_to_invite(email: str) -> User:
    members = User.objects.with_contact_email(email).filter(is_active=True, is_guest=False)
    account = members.order_by(EMAIL_ACCOUNTS_FIRST).first()
    if account is None:
        raise NoAccountToInviteError
    return account
