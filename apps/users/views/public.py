from rest_framework import permissions
from rest_framework.throttling import BaseThrottle, ScopedRateThrottle
from rest_framework.views import APIView


class PublicView(APIView):
    authentication_classes = ()
    permission_classes: tuple[type[permissions.BasePermission], ...] = (permissions.AllowAny,)
    throttle_classes: tuple[type[BaseThrottle], ...] = (ScopedRateThrottle,)
