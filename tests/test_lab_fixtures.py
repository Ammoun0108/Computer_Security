from testing.lab_fixtures import LAB_USERS, LAB_OWNERS, LAB_TRUSTED_SMS


def test_two_owners_two_vehicles_distinct():
    assert len(LAB_USERS) >= 2
    assert len(LAB_OWNERS) >= 2
    owners = list(LAB_OWNERS.values())
    assert len(set(owners)) >= 2
    for vid, user in LAB_OWNERS.items():
        assert user in LAB_USERS
        assert vid in LAB_TRUSTED_SMS
