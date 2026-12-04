from django.core.management.base import BaseCommand

from apps.users.services.demo_users import find_or_create_demo_users


class Command(BaseCommand):
    help = "Create the demo users every new guest is friends with. Existing ones are kept."

    def handle(self, *_args: object, **_options: object) -> None:
        demo_users = find_or_create_demo_users()
        self.stdout.write(f"{len(demo_users)} demo users are ready.")
