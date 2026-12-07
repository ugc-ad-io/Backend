import server


def test_directory_publishes_creator_rate_from_onboarding():
    creator = {"id": "c1", "profile": {"rate_card": {"raw_payout": "1800"}}}
    assert server.creator_directory_public_view(creator, 0)["budget_range"] == 1800


def test_directory_uses_portfolio_price_when_flat_rate_is_absent():
    creator = {"id": "c2", "portfolio": ["/uploads/example.mp4"], "profile": {"rate_card": {"raw_payout": "0"}, "portfolio_items": [{"price": "2,300"}]}}
    assert server.creator_directory_public_view(creator, 0)["budget_range"] == 2300


def test_creator_listed_under_every_category_they_picked():
    creator = {"profile": {"primary_category": "fashion",
                           "content_categories": ["fashion", "Beauty", "home"],
                           "contentCategories": ["beauty", "food"]}}
    assert server.creator_categories(creator, "fashion") == ["fashion", "Beauty", "home", "food"]
    for category in ("fashion", "beauty", "home", "food"):
        assert server.creator_matches_directory_filters(creator, category, None, None, None, None)
    assert not server.creator_matches_directory_filters(creator, "tech", None, None, None, None)
    assert server.creator_directory_public_view(creator, 0)["categories"] == ["fashion", "Beauty", "home", "food"]
