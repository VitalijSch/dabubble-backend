from typing import TYPE_CHECKING

from django.http import HttpRequest, HttpResponse
from rest_framework import authentication, exceptions, permissions
from rest_framework.request import Request

if TYPE_CHECKING:
    from rest_framework.views import APIView

CSRF_CHECK_FAILED = "Deine Sitzung ist abgelaufen. Bitte lade die Seite neu und versuche es erneut."


def passes_csrf_check(request: HttpRequest) -> bool:
    check = authentication.CSRFCheck(never_called)
    check.process_request(request)
    return check.process_view(request, never_called, (), {}) is None


def never_called(_request: HttpRequest) -> HttpResponse:
    raise NotImplementedError


class SessionCookieAuthentication(authentication.SessionAuthentication):
    def enforce_csrf(self, request: Request) -> None:
        if not passes_csrf_check(request):
            raise exceptions.PermissionDenied(CSRF_CHECK_FAILED)


class HasValidCsrfToken(permissions.BasePermission):
    message = CSRF_CHECK_FAILED

    def has_permission(self, request: Request, _view: APIView) -> bool:
        return passes_csrf_check(request)
