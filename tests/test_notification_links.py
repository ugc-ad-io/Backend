import pytest

from notification_links import canonical_notification_link, notification_email_url


@pytest.mark.parametrize('source, destination', [
    ('/deals?campaign=c&creator=u#delivery', '/my-deals?campaign=c&creator=u#delivery'),
    ('/chat?conv=u', '/messages?conv=u'),
    ('/payouts/', '/withdrawal'),
    ('/creator-dashboard', '/dashboard/creator'),
    ('/dashboard/creator/inbox', '/messages'),
    ('/dashboard/business/deals', '/dashboard/business/all-campaigns'),
    ('/campaigns/c', '/dashboard/business/campaign/c'),
    ('/dashboard/business/campaigns/c/shortlist?creator=u#bids', '/dashboard/business/campaign/c?creator=u#bids'),
    ('/admin/campaigns/c', '/dashboard/admin/campaigns'),
    ('/dashboard/admin/campaigns/c', '/dashboard/admin/campaigns'),
    ('/admin/match-queue', '/dashboard/admin/campaigns'),
    ('/admin/campaigns', '/dashboard/admin/campaigns'),
    ('/dashboard/admin/flagged-messages', '/dashboard/admin/flagged'),
    ('/my-deals?deal=UGC123', '/my-deals?deal=UGC123'),
    ('/team/accept?token=abc', '/team/accept?token=abc'),
    ('https://example.com/chat', 'https://example.com/chat'),
])
def test_legacy_destinations(source, destination):
    assert canonical_notification_link(source) == destination


@pytest.mark.parametrize('base', ['https://www.ugcad.io/', 'https://app.ugcad.io', None])
def test_email_cta_uses_frontend_and_current_route(base):
    assert notification_email_url('/chat?conv=u', base) == 'https://www.ugcad.io/messages?conv=u'


def test_absolute_old_api_link_is_repaired():
    assert notification_email_url('https://app.ugcad.io/payouts', 'https://www.ugcad.io') == 'https://www.ugcad.io/withdrawal'


def test_configured_staging_frontend_is_preserved():
    assert notification_email_url('/deals', 'https://staging.ugcad.io') == 'https://staging.ugcad.io/my-deals'


@pytest.mark.parametrize('path, expected', [
    ('/chat?conv=u&campaign=c', '/messages?conv=u&campaign=c'),
    ('/dashboard/business/campaigns/c/shortlist', '/dashboard/business/campaign/c'),
    ('/admin/campaigns/c', '/dashboard/admin/campaigns'),
    ('/auth?view=reset&email=name%40example.com', '/auth?view=reset&email=name%40example.com'),
])
def test_rendered_email_buttons_use_repaired_urls(monkeypatch, path, expected):
    import html
    import re
    import server

    monkeypatch.setenv('FRONTEND_URL', 'https://app.ugcad.io')
    for document in [server._email_button('Open app', path),
                     server._notification_email_html('Campaign update', 'Updated', path, 'Name')]:
        href = html.unescape(re.search(r'href="([^"]+)"', document)[1])
        assert href == 'https://www.ugcad.io' + expected
