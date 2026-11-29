import io
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml
from django.conf import settings
from django.core.management import call_command
from django.urls import reverse
from rest_framework.test import APIClient

from apps.users.tests.factories import UserFactory

SCHEMA_FILE = Path(settings.BASE_DIR) / "openapi.yaml"

type SchemaNode = dict[str, object]


@dataclass(frozen=True)
class FieldErrorsCase:
    path: str
    component_name: str
    fields: set[str]


def generate_schema() -> str:
    out = io.StringIO()
    call_command("spectacular", "--validate", "--fail-on-warn", stdout=out)
    return out.getvalue()


@pytest.fixture(scope="module")
def schema() -> SchemaNode:
    return as_node(yaml.safe_load(generate_schema()))


def as_node(value: object) -> SchemaNode:
    if not isinstance(value, dict):
        raise TypeError(f"Expected an object in the schema, got {value!r}")
    return value


def node_at(document: SchemaNode, *keys: str) -> SchemaNode:
    current = document
    for key in keys:
        current = as_node(current[key])
    return current


def component(schema: SchemaNode, name: str) -> SchemaNode:
    return node_at(schema, "components", "schemas", name)


def referenced_component(schema: SchemaNode, response: SchemaNode) -> SchemaNode:
    reference = node_at(response, "content", "application/json", "schema")["$ref"]
    assert isinstance(reference, str)
    return component(schema, reference.rsplit("/", 1)[-1])


def response_schema(schema: SchemaNode, path: str, status: str) -> SchemaNode:
    response = node_at(schema, "paths", path, "post", "responses", status)
    return referenced_component(schema, response)


def test_committed_schema_is_up_to_date() -> None:
    assert SCHEMA_FILE.read_text() == generate_schema(), (
        "openapi.yaml is out of date. Run `make schema` and commit the file."
    )


def test_uploaded_avatar_is_a_binary_file_in_the_request(schema: SchemaNode) -> None:
    avatar = node_at(component(schema, "RegisterRequest"), "properties", "avatar")

    assert avatar["format"] == "binary"


@pytest.mark.django_db
def test_user_default_avatar_may_be_blank(schema: SchemaNode) -> None:
    user = UserFactory.create(avatar="avatars/me.png", default_avatar="")
    client = APIClient()
    client.force_authenticate(user)

    assert client.get(reverse("users:me")).json()["default_avatar"] == ""
    options = node_at(component(schema, "User"), "properties", "default_avatar")["oneOf"]
    assert isinstance(options, list)
    assert {"$ref": "#/components/schemas/BlankEnum"} in options


@pytest.mark.parametrize(
    "case",
    [
        FieldErrorsCase(
            "/api/v1/auth/register/",
            "RegisterValidationError",
            {"full_name", "email", "password", "accept_privacy_policy", "avatar"},
        ),
        FieldErrorsCase(
            "/api/v1/auth/register/validate/",
            "RegisterDetailsValidationError",
            {"full_name", "email", "password", "accept_privacy_policy"},
        ),
    ],
    ids=["register", "validate"],
)
def test_field_errors_are_documented(schema: SchemaNode, case: FieldErrorsCase) -> None:
    errors = response_schema(schema, case.path, "400")
    error_fields = node_at(errors, "properties")

    assert errors == component(schema, case.component_name)
    assert case.fields | {"non_field_errors"} <= error_fields.keys()
    assert error_fields["email" if "email" in case.fields else "full_name"] == {
        "type": "array",
        "items": {"type": "string"},
    }


@pytest.mark.parametrize(
    "path",
    ["/api/v1/auth/register/", "/api/v1/auth/register/validate/", "/api/v1/auth/verify-email/"],
)
def test_rate_limit_is_documented(schema: SchemaNode, path: str) -> None:
    assert response_schema(schema, path, "429") == component(schema, "ErrorDetail")


def test_verify_email_documents_both_error_shapes(schema: SchemaNode) -> None:
    response = node_at(schema, "paths", "/api/v1/auth/verify-email/", "post", "responses", "400")
    options = referenced_component(schema, response)["oneOf"]

    assert isinstance(options, list)
    assert {"$ref": "#/components/schemas/ErrorDetail"} in options
    assert {"$ref": "#/components/schemas/VerifyEmailValidationError"} in options


def test_me_documents_missing_login(schema: SchemaNode) -> None:
    response = node_at(schema, "paths", "/api/v1/me/", "get", "responses", "403")

    assert node_at(response, "content", "application/json", "schema") == {
        "$ref": "#/components/schemas/ErrorDetail"
    }


def test_endpoints_are_grouped_by_feature(schema: SchemaNode) -> None:
    operation = node_at(schema, "paths", "/api/v1/auth/register/", "post")

    assert operation["tags"] == ["auth"]
    assert operation["operationId"] == "auth_register_create"
