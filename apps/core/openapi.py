from functools import cache

from drf_spectacular.utils import OpenApiResponse, PolymorphicProxySerializer
from rest_framework import serializers


class ErrorDetailSerializer(serializers.Serializer[dict[str, str]]):
    __doc__ = 'A single error message, e.g. "not logged in" or "too many requests".'

    detail = serializers.CharField()


def _message_list_field() -> serializers.ListField:
    return serializers.ListField(child=serializers.CharField(), required=False)


@cache
def _validation_error_serializer[Data](
    serializer_class: type[serializers.Serializer[Data]],
) -> type[serializers.Serializer[dict[str, list[str]]]]:
    name = serializer_class.__name__.removesuffix("Serializer")
    writable = [
        field_name for field_name, field in serializer_class().fields.items() if not field.read_only
    ]
    attrs: dict[str, object] = {field_name: _message_list_field() for field_name in writable}
    attrs["non_field_errors"] = _message_list_field()
    attrs["__doc__"] = f"Field errors: one or more German messages per invalid field ({name})."
    return type(f"{name}ValidationErrorSerializer", (serializers.Serializer,), attrs)


def validation_error_response[Data](
    serializer_class: type[serializers.Serializer[Data]],
) -> OpenApiResponse:
    return OpenApiResponse(
        response=_validation_error_serializer(serializer_class),
        description="The data is invalid. Messages per field, ready to show under the inputs.",
    )


def _error_response(description: str) -> OpenApiResponse:
    return OpenApiResponse(response=ErrorDetailSerializer, description=description)


def validation_or_detail_error_response[Data](
    serializer_class: type[serializers.Serializer[Data]], *, component_name: str, description: str
) -> OpenApiResponse:
    return OpenApiResponse(
        response=PolymorphicProxySerializer(
            component_name=component_name,
            serializers=[_validation_error_serializer(serializer_class), ErrorDetailSerializer],
            resource_type_field_name=None,
        ),
        description=description,
    )


RATE_LIMITED = _error_response("Too many requests. Try again later.")
NOT_LOGGED_IN = _error_response("Not logged in.")
NOT_LOGGED_IN_OR_CSRF_CHECK_FAILED = _error_response("Not logged in, or the CSRF check failed.")
CSRF_CHECK_FAILED = _error_response(
    "The CSRF check failed: the `csrftoken` cookie or the `X-CSRFToken` header is missing or "
    "wrong. Fetch a new cookie from `auth/csrf/` and try again."
)
