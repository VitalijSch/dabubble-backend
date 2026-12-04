from django.urls import path

from .views.answering import AcceptInvitationView, InvitationView
from .views.friends import FriendsView, FriendView
from .views.invitation_lists import ReceivedInvitationsView, SentInvitationsView
from .views.sending import InvitationsView

app_name = "friends"

urlpatterns = [
    path("friends/", FriendsView.as_view(), name="friends"),
    path("friends/<int:user_id>/", FriendView.as_view(), name="friend"),
    path("friends/invitations/", InvitationsView.as_view(), name="invitations"),
    path(
        "friends/invitations/received/",
        ReceivedInvitationsView.as_view(),
        name="received-invitations",
    ),
    path("friends/invitations/sent/", SentInvitationsView.as_view(), name="sent-invitations"),
    path(
        "friends/invitations/<int:invitation_id>/",
        InvitationView.as_view(),
        name="invitation",
    ),
    path(
        "friends/invitations/<int:invitation_id>/accept/",
        AcceptInvitationView.as_view(),
        name="accept-invitation",
    ),
]
