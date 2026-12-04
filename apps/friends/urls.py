from django.urls import path

from .views import InvitationsView

app_name = "friends"

urlpatterns = [
    path("friends/invitations/", InvitationsView.as_view(), name="invitations"),
]
