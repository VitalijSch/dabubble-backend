from django.urls import path

from .views import InvitationsView, ReceivedInvitationsView, SentInvitationsView

app_name = "friends"

urlpatterns = [
    path("friends/invitations/", InvitationsView.as_view(), name="invitations"),
    path(
        "friends/invitations/received/",
        ReceivedInvitationsView.as_view(),
        name="received-invitations",
    ),
    path("friends/invitations/sent/", SentInvitationsView.as_view(), name="sent-invitations"),
]
