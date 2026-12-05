from collections.abc import Callable
from contextlib import AbstractContextManager

from apps.users.models import User
from apps.users.tests.factories import UserFactory

from .invitations import GRACE_EMAIL

type CommitCatcher = Callable[..., AbstractContextManager[list[Callable[[], object]]]]


def ada_and_grace() -> tuple[User, User]:
    return UserFactory.create(), UserFactory.create(email=GRACE_EMAIL)
