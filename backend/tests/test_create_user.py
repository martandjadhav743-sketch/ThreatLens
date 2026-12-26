import pytest

from app.create_user import create_user


@pytest.mark.parametrize("email", ["analyst@threatlens.local", "not-an-email", "a@b"])
def test_create_user_rejects_invalid_email(email):
    with pytest.raises(ValueError, match="Invalid email"):
        create_user(None, email, "Name", "a-long-enough-password", "soc_analyst")
