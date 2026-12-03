from drf_spectacular.utils import OpenApiResponse, extend_schema, extend_schema_view
from rest_framework import exceptions, generics
from rest_framework.request import Request
from rest_framework.response import Response

from apps.core.openapi import NOT_LOGGED_IN, ErrorDetailSerializer, validation_error_response
from apps.users.models import User
from apps.users.serializers import ProfileChangeSerializer, UserSerializer
from apps.users.services import profiles

PROFILE_NOT_EDITABLE = "Gäste und Google-Konten können ihr Profil nicht bearbeiten."

NOT_ALLOWED_TO_EDIT = OpenApiResponse(
    response=ErrorDetailSerializer,
    description=(
        "Not logged in, the CSRF check failed, or the account is a guest or a Google account. "
        "Guests and Google accounts can't edit their profile: Google accounts take name and "
        "picture from Google on every login."
    ),
)


@extend_schema_view(
    get=extend_schema(
        description="The currently logged-in user.",
        responses={200: UserSerializer, 403: NOT_LOGGED_IN},
    ),
    patch=extend_schema(
        description=(
            "Change the logged-in user's name and avatar. Send only the fields that change.\n"
            "\n"
            "Upload an avatar as `multipart/form-data`; everything else may also be JSON. "
            "A replaced uploaded avatar is deleted. The email changes through `me/email/`.\n"
            "\n"
            "Needs the `X-CSRFToken` header (see `auth/csrf/`)."
        ),
        request=ProfileChangeSerializer,
        responses={
            200: OpenApiResponse(response=UserSerializer, description="The changed profile."),
            400: validation_error_response(ProfileChangeSerializer),
            403: NOT_ALLOWED_TO_EDIT,
        },
    ),
)
class MeView(generics.RetrieveAPIView[User]):
    serializer_class = UserSerializer

    def get_object(self) -> User:
        return logged_in_user(self.request)

    def patch(self, request: Request) -> Response:
        serializer = ProfileChangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = logged_in_user(request)
        change_profile_or_explain(user, profiles.ProfileChange(**serializer.validated_data))
        return Response(UserSerializer(user, context={"request": request}).data)


def logged_in_user(request: Request) -> User:
    user = request.user
    if not isinstance(user, User):
        raise exceptions.NotAuthenticated
    return user


def change_profile_or_explain(user: User, change: profiles.ProfileChange) -> None:
    try:
        profiles.change_profile(user, change)
    except profiles.ProfileNotEditableError as error:
        raise exceptions.PermissionDenied(PROFILE_NOT_EDITABLE) from error
