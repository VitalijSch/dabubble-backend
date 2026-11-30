import io
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path

import pytest
import yaml
from django.conf import settings
from django.core.management import call_command
from django.urls import reverse
from rest_framework.test import APIClient

SCHEMA_FILE = Path(settings.BASE_DIR) / "openapi.yaml"

type SchemaNode = dict[str, object]


@dataclass(frozen=True)
class FieldErrorsCase:
    path: str
    component_name: str
    fields: set[str]


def generate_schema() -> str:
    schema_text = io.StringIO()
    call_command("spectacular", "--validate", "--fail-on-warn", stdout=schema_text)
    return schema_text.getvalue()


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


@pytest.mark.django_db
def test_schema_is_served() -> None:
    response = APIClient().get(reverse("schema"))

    assert response.status_code == HTTPStatus.OK


def test_committed_schema_is_up_to_date() -> None:
    assert SCHEMA_FILE.read_text() == generate_schema(), (
        "openapi.yaml is out of date. Run `make schema` and commit the file."
    )


def test_uploaded_avatar_is_a_binary_file_in_the_request(schema: SchemaNode) -> None:
    avatar = node_at(component(schema, "SignUpRequest"), "properties", "avatar")

    assert avatar["format"] == "binary"


def test_schema_allows_a_blank_default_avatar(schema: SchemaNode) -> None:
    options = node_at(component(schema, "User"), "properties", "default_avatar")["oneOf"]
    assert isinstance(options, list)
    assert {"$ref": "#/components/schemas/BlankEnum"} in options


@pytest.mark.parametrize(
    "case",
    [
        FieldErrorsCase(
            "/api/v1/auth/sign-up/",
            "SignUpValidationError",
            {"full_name", "email", "password", "accept_privacy_policy", "avatar"},
        ),
        FieldErrorsCase(
            "/api/v1/auth/sign-up/check/",
            "SignUpDetailsValidationError",
            {"full_name", "email", "password", "accept_privacy_policy"},
        ),
    ],
    ids=["sign-up", "sign-up check"],
)
def test_field_errors_are_documented(schema: SchemaNode, case: FieldErrorsCase) -> None:
    errors = response_schema(schema, case.path, "400")
    error_fields = node_at(errors, "properties")

    assert errors == component(schema, case.component_name)
    assert case.fields | {"non_field_errors"} <= error_fields.keys()
    assert error_fields["email"] == {
        "type": "array",
        "items": {"type": "string"},
    }


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/auth/sign-up/",
        "/api/v1/auth/sign-up/check/",
        "/api/v1/auth/verify-email/",
        "/api/v1/auth/login/",
        "/api/v1/auth/guest-login/",
    ],
)
def test_rate_limit_is_documented(schema: SchemaNode, path: str) -> None:
    assert response_schema(schema, path, "429") == component(schema, "ErrorDetail")


@pytest.mark.parametrize(
    ("path", "field_errors_component"),
    [
        ("/api/v1/auth/verify-email/", "VerifyEmailValidationError"),
        ("/api/v1/auth/login/", "LoginValidationError"),
    ],
    ids=["verify email", "login"],
)
def test_field_errors_and_detail_are_both_documented(
    schema: SchemaNode, path: str, field_errors_component: str
) -> None:
    response = node_at(schema, "paths", path, "post", "responses", "400")
    options = referenced_component(schema, response)["oneOf"]

    assert isinstance(options, list)
    assert {"$ref": "#/components/schemas/ErrorDetail"} in options
    assert {"$ref": f"#/components/schemas/{field_errors_component}"} in options


@pytest.mark.parametrize(
    "path", ["/api/v1/auth/login/", "/api/v1/auth/guest-login/", "/api/v1/auth/logout/"]
)
def test_failed_csrf_check_is_documented(schema: SchemaNode, path: str) -> None:
    assert response_schema(schema, path, "403") == component(schema, "ErrorDetail")


@pytest.mark.parametrize("path", ["/api/v1/auth/login/", "/api/v1/auth/guest-login/"])
def test_login_answers_with_the_user(schema: SchemaNode, path: str) -> None:
    assert response_schema(schema, path, "200") == component(schema, "User")


def test_me_documents_missing_login(schema: SchemaNode) -> None:
    response = node_at(schema, "paths", "/api/v1/me/", "get", "responses", "403")

    assert node_at(response, "content", "application/json", "schema") == {
        "$ref": "#/components/schemas/ErrorDetail"
    }


def test_endpoints_are_grouped_by_feature(schema: SchemaNode) -> None:
    operation = node_at(schema, "paths", "/api/v1/auth/sign-up/", "post")

    assert operation["tags"] == ["auth"]
    assert operation["operationId"] == "auth_sign_up_create"
