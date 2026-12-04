from factory.declarations import SubFactory
from factory.django import DjangoModelFactory

from apps.friends.models import Friendship
from apps.users.tests.factories import UserFactory


class InvitationFactory(DjangoModelFactory[Friendship]):
    class Meta:
        model = Friendship

    inviter = SubFactory(UserFactory)
    invitee = SubFactory(UserFactory)
