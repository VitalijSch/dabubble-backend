from collections.abc import Iterator
from contextlib import contextmanager

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from apps.friends.live_updates import (
    InvitationChange,
    tell_both_after_commit,
    tell_both_friendship_ended_after_commit,
)
from apps.friends.models import Friendship
from apps.friends.selectors import visible_users
from apps.users.models import User

EMAIL_ACCOUNTS_FIRST = F("email").asc(nulls_last=True)


class GuestsCannotInviteError(Exception):
    pass


class InvitationRefusedError(Exception):
    pass


class NoAccountToInviteError(InvitationRefusedError):
    pass


class InvitingYourselfError(InvitationRefusedError):
    pass


class AlreadyFriendsError(InvitationRefusedError):
    pass


class AlreadyInvitedError(InvitationRefusedError):
    pass


class InvitationNotFoundError(Exception):
    pass


class NotFriendsError(Exception):
    pass


def send_or_accept_invitation(user: User, email: str) -> Friendship:
    if user.is_guest:
        raise GuestsCannotInviteError
    other = account_to_invite(email)
    with one_change_per_pair_at_a_time(user, other):
        check_can_invite(user, other)
        invitation_from_other = Friendship.objects.filter(inviter=other, invitee=user).first()
        if invitation_from_other is None:
            return invite(user, other)
        accept(invitation_from_other)
        return invitation_from_other


def account_to_invite(email: str) -> User:
    members = User.objects.with_contact_email(email).filter(is_active=True, is_guest=False)
    account = members.order_by(EMAIL_ACCOUNTS_FIRST).first()
    if account is None:
        raise NoAccountToInviteError
    return account


@contextmanager
def one_change_per_pair_at_a_time(one: User, other: User) -> Iterator[None]:
    with transaction.atomic():
        lock_rows_of(one, other)
        yield


def lock_rows_of(one: User, other: User) -> None:
    pair = User.objects.select_for_update().filter(pk__in=[one.pk, other.pk])
    list(pair.order_by("pk"))


def check_can_invite(inviter: User, invitee: User) -> None:
    if invitee == inviter:
        raise InvitingYourselfError
    if Friendship.objects.between(inviter, invitee).accepted().exists():
        raise AlreadyFriendsError
    if Friendship.objects.filter(inviter=inviter, invitee=invitee).exists():
        raise AlreadyInvitedError


def invite(inviter: User, invitee: User) -> Friendship:
    invitation = Friendship.objects.create(inviter=inviter, invitee=invitee)
    tell_both_after_commit(invitation, InvitationChange.SENT)
    return invitation


def accept(invitation: Friendship) -> None:
    invitation.accepted_at = timezone.now()
    invitation.save(update_fields=["accepted_at", "updated_at"])
    tell_both_after_commit(invitation, InvitationChange.ACCEPTED)


def accept_invitation(user: User, invitation_id: int) -> Friendship:
    inviter = waiting_invitation(user, invitation_id).inviter
    with one_change_per_pair_at_a_time(user, inviter):
        invitation = waiting_invitation(user, invitation_id)
        accept(invitation)
        return invitation


def waiting_invitation(invitee: User, invitation_id: int) -> Friendship:
    received = Friendship.objects.filter(pk=invitation_id, invitee=invitee).pending()
    invitation = received.select_related("inviter").first()
    if invitation is None:
        raise InvitationNotFoundError
    return invitation


def decline_or_withdraw_invitation(user: User, invitation_id: int) -> None:
    other = other_person_in(waiting_invitation_involving(user, invitation_id), user)
    with one_change_per_pair_at_a_time(user, other):
        remove(waiting_invitation_involving(user, invitation_id))


def waiting_invitation_involving(user: User, invitation_id: int) -> Friendship:
    waiting = Friendship.objects.filter(pk=invitation_id).involving(user).pending()
    invitation = waiting.select_related("inviter", "invitee").first()
    if invitation is None:
        raise InvitationNotFoundError
    return invitation


def remove(invitation: Friendship) -> None:
    tell_both_after_commit(invitation, InvitationChange.REMOVED)
    invitation.delete()


def other_person_in(invitation: Friendship, user: User) -> User:
    if invitation.inviter == user:
        return invitation.invitee
    return invitation.inviter


def unfriend(user: User, friend_id: int) -> None:
    friend = friend_of(user, friend_id)
    with one_change_per_pair_at_a_time(user, friend):
        end(friendship_between(user, friend))


def friend_of(user: User, friend_id: int) -> User:
    friend = visible_users(user).filter(pk=friend_id).first()
    if friend is None:
        raise NotFriendsError
    return friend


def friendship_between(user: User, friend: User) -> Friendship:
    friendship = Friendship.objects.between(user, friend).accepted().first()
    if friendship is None:
        raise NotFriendsError
    return friendship


def end(friendship: Friendship) -> None:
    tell_both_friendship_ended_after_commit(friendship)
    friendship.delete()


def befriend_demo_users(guest: User) -> None:
    accepted_at = timezone.now()
    friendships = [
        Friendship(inviter=demo_user, invitee=guest, accepted_at=accepted_at)
        for demo_user in User.objects.filter(is_demo=True)
    ]
    Friendship.objects.bulk_create(friendships)
