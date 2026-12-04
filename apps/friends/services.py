from apps.friends.models import Friendship
from apps.users.models import User


def invite_friend(inviter: User, email: str) -> Friendship:
    invitee = User.objects.with_contact_email(email).get()
    return Friendship.objects.create(inviter=inviter, invitee=invitee)
