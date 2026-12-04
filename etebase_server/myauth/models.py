import typing as t

from django.contrib.auth.models import AbstractUser, UserManager as DjangoUserManager
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

if t.TYPE_CHECKING:
    from django.db.models.fields.related_descriptors import RelatedManager

    from etebase_server.django.models import Collection, CollectionInvitation, CollectionMember, UserInfo
    from etebase_server.django.token_auth.models import AuthToken


class UserManager(DjangoUserManager):
    def get_by_natural_key(self, username: t.Optional[str]):
        return self.get(**{self.model.USERNAME_FIELD + "__iexact": username})


class User(AbstractUser):
    id: int
    username_validator = UnicodeUsernameValidator()

    objects: t.ClassVar[UserManager] = UserManager()

    # Reverse relations, declared for the type checker.
    if t.TYPE_CHECKING:
        userinfo: "UserInfo"
        collection_set: "RelatedManager[Collection]"
        collectionmember_set: "RelatedManager[CollectionMember]"
        incoming_invitations: "RelatedManager[CollectionInvitation]"
        auth_token_set: "RelatedManager[AuthToken]"

    username = models.CharField(
        _("username"),
        max_length=150,
        unique=True,
        help_text=_("Required. 150 characters or fewer. Letters, digits and ./-/_ only."),
        validators=[username_validator],
        error_messages={
            "unique": _("A user with that username already exists."),
        },
    )

    @classmethod
    def normalize_username(cls, username: str):
        return super().normalize_username(username).lower()


UserType = User


def get_typed_user_model() -> t.Type[UserType]:
    from django.contrib.auth import get_user_model

    ret: t.Any = get_user_model()
    return ret
