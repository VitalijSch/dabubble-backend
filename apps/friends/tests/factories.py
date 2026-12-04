from django.utils import timezone
from factory.declarations import LazyFunction, SubFactory
from factory.django import DjangoModelFactory

from apps.friends.models import Friendship
from apps.users.tests.factories import UserFactory


class InvitationFactory(DjangoModelFactory[Friendship]):
    class Meta:
        model = Friendship

    inviter = SubFactory(UserFactory)
    invitee = SubFactory(UserFactory)


class FriendshipFactory(InvitationFactory):
    accepted_at = LazyFunction(timezone.now)
