from collections.abc import Callable
from contextlib import AbstractContextManager

import pytest

from apps.friends.services import (
    AlreadyInvitedError,
    NotFriendsError,
    accept_invitation,
    decline_or_withdraw_invitation,
    send_or_accept_invitation,
    unfriend,
)
from apps.notifications.tests.connections import (
    has_waiting_message,
    next_event_on,
    open_connection_of,
)
from apps.users.models import User
from apps.users.tests.factories import UserFactory

from .factories import FriendshipFactory, InvitationFactory
from .invitations import GRACE_EMAIL

pytestmark = pytest.mark.django_db

type CommitCatcher = Callable[..., AbstractContextManager[list[Callable[[], object]]]]

SENT = "friend_invitation.sent"
ACCEPTED = "friend_invitation.accepted"
REMOVED = "friend_invitation.removed"
FRIENDSHIP_ENDED = "friendship.ended"


def ada_and_grace() -> tuple[User, User]:
    return UserFactory.create(), UserFactory.create(email=GRACE_EMAIL)


def test_inviter_and_invitee_both_hear_about_a_new_invitation(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    adas_tab, graces_tab = open_connection_of(ada.pk), open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True):
        invitation = send_or_accept_invitation(ada, GRACE_EMAIL)

    expected = {"type": SENT, "invitation_id": invitation.pk}
    assert next_event_on(adas_tab) == expected
    assert next_event_on(graces_tab) == expected


def test_inviter_and_invitee_both_hear_about_an_accepted_invitation(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)
    adas_tab, graces_tab = open_connection_of(ada.pk), open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True):
        accept_invitation(ada, invitation.pk)

    expected = {"type": ACCEPTED, "invitation_id": invitation.pk}
    assert next_event_on(adas_tab) == expected
    assert next_event_on(graces_tab) == expected


def test_inviting_someone_who_invited_you_announces_an_accepted_invitation(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)
    graces_tab = open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True):
        send_or_accept_invitation(ada, GRACE_EMAIL)

    assert next_event_on(graces_tab) == {"type": ACCEPTED, "invitation_id": invitation.pk}


def test_nothing_is_announced_before_the_change_is_saved(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    graces_tab = open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=False) as waiting_for_commit:
        send_or_accept_invitation(ada, GRACE_EMAIL)

    assert not has_waiting_message(graces_tab)
    assert len(waiting_for_commit) == 1


def test_a_refused_invitation_announces_nothing(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    InvitationFactory.create(inviter=ada, invitee=grace)
    graces_tab = open_connection_of(grace.pk)

    with (
        django_capture_on_commit_callbacks(execute=True),
        pytest.raises(AlreadyInvitedError),
    ):
        send_or_accept_invitation(ada, GRACE_EMAIL)

    assert not has_waiting_message(graces_tab)


def test_declining_tells_the_inviter_only_that_the_invitation_was_removed(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)
    invitation_id = invitation.pk
    adas_tab, graces_tab = open_connection_of(ada.pk), open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True):
        decline_or_withdraw_invitation(ada, invitation_id)

    expected = {"type": REMOVED, "invitation_id": invitation_id}
    assert next_event_on(graces_tab) == expected
    assert next_event_on(adas_tab) == expected


def test_withdrawing_tells_the_invitee_that_the_invitation_was_removed(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    invitation = InvitationFactory.create(inviter=grace, invitee=ada)
    invitation_id = invitation.pk
    adas_tab, graces_tab = open_connection_of(ada.pk), open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True):
        decline_or_withdraw_invitation(grace, invitation_id)

    expected = {"type": REMOVED, "invitation_id": invitation_id}
    assert next_event_on(adas_tab) == expected
    assert next_event_on(graces_tab) == expected


def test_unfriending_tells_each_person_who_they_are_no_longer_friends_with(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    FriendshipFactory.create(inviter=grace, invitee=ada)
    adas_tab, graces_tab = open_connection_of(ada.pk), open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True):
        unfriend(ada, grace.pk)

    assert next_event_on(adas_tab) == {"type": FRIENDSHIP_ENDED, "friend_id": grace.pk}
    assert next_event_on(graces_tab) == {"type": FRIENDSHIP_ENDED, "friend_id": ada.pk}


def test_unfriending_someone_who_is_no_friend_announces_nothing(
    django_capture_on_commit_callbacks: CommitCatcher,
) -> None:
    ada, grace = ada_and_grace()
    InvitationFactory.create(inviter=ada, invitee=grace)
    graces_tab = open_connection_of(grace.pk)

    with django_capture_on_commit_callbacks(execute=True), pytest.raises(NotFriendsError):
        unfriend(ada, grace.pk)

    assert not has_waiting_message(graces_tab)
