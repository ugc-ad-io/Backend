"""Canonical destinations for current and previously sent notification links."""
import re
from urllib.parse import urlsplit, urlunsplit


LEGACY_LINKS = {
    '/creator/kyc': '/kyc',
    '/dashboard/creator/kyc': '/kyc',
    '/deals': '/my-deals',
    '/chat': '/messages',
    '/payouts': '/withdrawal',
    '/creator-dashboard': '/dashboard/creator',
    '/dashboard/creator/inbox': '/messages',
    '/dashboard/business/deals': '/dashboard/business/all-campaigns',
    '/admin/match-queue': '/dashboard/admin/campaigns',
    '/admin/campaigns': '/dashboard/admin/campaigns',
    '/dashboard/admin/flagged-messages': '/dashboard/admin/flagged',
}
APP_HOSTS = {'ugcad.io', 'www.ugcad.io', 'app.ugcad.io'}


def canonical_notification_link(link):
    if not link:
        return link
    parsed = urlsplit(str(link))
    if parsed.netloc and parsed.hostname not in APP_HOSTS:
        return str(link)
    path = parsed.path.rstrip('/') or '/'
    campaign = re.fullmatch(r'/(?:dashboard/business/campaigns|campaigns)/([^/]+)(?:/shortlist)?', path)
    if campaign:
        path = f'/dashboard/business/campaign/{campaign[1]}'
    elif re.fullmatch(r'/(?:admin|dashboard/admin)/campaigns/[^/]+', path):
        path = '/dashboard/admin/campaigns'
    else:
        path = LEGACY_LINKS.get(path, path)
    # app.ugcad.io serves the API, so email CTAs must use the web frontend.
    origin = 'www.ugcad.io' if parsed.hostname == 'app.ugcad.io' else parsed.netloc
    return urlunsplit((parsed.scheme, origin, path, parsed.query, parsed.fragment))


def notification_email_url(link, frontend_url):
    base = (frontend_url or 'https://www.ugcad.io').rstrip('/')
    if urlsplit(base).hostname == 'app.ugcad.io':
        base = 'https://www.ugcad.io'
    target = canonical_notification_link(link or '/auth')
    return target if urlsplit(target).netloc else f"{base}/{target.lstrip('/')}"
