from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import exceptions, generics

from apps.core.openapi import NOT_LOGGED_IN
from apps.users.models import User
from apps.users.serializers import UserSerializer


@extend_schema_view(
    get=extend_schema(
        description="The currently logged-in user.",
        responses={200: UserSerializer, 403: NOT_LOGGED_IN},
    )
)
class MeView(generics.RetrieveAPIView[User]):
    serializer_class = UserSerializer

    def get_object(self) -> User:
        user = self.request.user
        if not isinstance(user, User):
            raise exceptions.NotAuthenticated
        return user
