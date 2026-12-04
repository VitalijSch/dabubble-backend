from django.db.models import F
from django.utils import timezone

from apps.friends.models import Friendship
from apps.users.models import User

EMAIL_ACCOUNTS_FIRST = F("email").asc(nulls_last=True)


class NoAccountToInviteError(Exception):
    pass


class InvitingYourselfError(Exception):
    pass


class AlreadyFriendsError(Exception):
    pass


class AlreadyInvitedError(Exception):
    pass


def send_or_accept_invitation(user: User, email: str) -> Friendship:
    other = account_to_invite(email)
    check_can_invite(user, other)
    invitation_from_other = Friendship.objects.filter(inviter=other, invitee=user).first()
    if invitation_from_other is None:
        return Friendship.objects.create(inviter=user, invitee=other)
    accept(invitation_from_other)
    return invitation_from_other


def account_to_invite(email: str) -> User:
    members = User.objects.with_contact_email(email).filter(is_active=True, is_guest=False)
    account = members.order_by(EMAIL_ACCOUNTS_FIRST).first()
    if account is None:
        raise NoAccountToInviteError
    return account


def check_can_invite(inviter: User, invitee: User) -> None:
    if invitee == inviter:
        raise InvitingYourselfError
    if Friendship.objects.between(inviter, invitee).accepted().exists():
        raise AlreadyFriendsError
    if Friendship.objects.filter(inviter=inviter, invitee=invitee).exists():
        raise AlreadyInvitedError


def accept(invitation: Friendship) -> None:
    invitation.accepted_at = timezone.now()
    invitation.save(update_fields=["accepted_at", "updated_at"])
