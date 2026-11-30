from drf_spectacular.authentication import SessionScheme


class SessionCookieScheme(SessionScheme):
    target_class = "apps.core.csrf.SessionCookieAuthentication"
