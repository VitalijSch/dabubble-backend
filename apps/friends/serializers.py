from rest_framework import serializers

from apps.friends.models import Friendship
from apps.users.models import EMAIL_MAX_LENGTH
from apps.users.serializers import PublicProfileSerializer


class InvitationRequestSerializer(serializers.Serializer[dict[str, str]]):
    __doc__ = "The email of the person to invite: their login email or their Google email."

    email = serializers.EmailField(max_length=EMAIL_MAX_LENGTH)


class InvitationSerializer(serializers.ModelSerializer[Friendship]):
    class Meta:
        model = Friendship
        fields = ("id", "person", "accepted_at")
        read_only_fields = fields


class SentInvitationSerializer(InvitationSerializer):
    __doc__ = "An invitation the logged-in user sent. `person` is the invited person."

    person = PublicProfileSerializer(source="invitee", read_only=True)


class ReceivedInvitationSerializer(InvitationSerializer):
    __doc__ = "An invitation the logged-in user received. `person` is the one who sent it."

    person = PublicProfileSerializer(source="inviter", read_only=True)


class FriendSerializer(PublicProfileSerializer):
    __doc__ = "A person in the logged-in user's friends list: the user themselves or a friend."

    is_online = serializers.BooleanField(
        read_only=True,
        help_text="Whether the person has DABubble open right now, in at least one browser tab.",
    )
    is_you = serializers.BooleanField(
        read_only=True,
        help_text="Whether this entry is the logged-in user themselves.",
    )

    class Meta(PublicProfileSerializer.Meta):
        fields = (*PublicProfileSerializer.Meta.fields, "is_online", "is_you")
        read_only_fields = fields
