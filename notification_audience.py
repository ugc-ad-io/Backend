"""Keep automatic brand and creator notices in their intended account audience."""
import re
from urllib.parse import urlsplit

from notification_links import APP_HOSTS


ROLE_PATHS = {
    'business': r'/(?:dashboard/business(?:[/?#]|$)|business(?:[/?#]|$))',
    'creator': r'/(?:dashboard/creator(?:[/?#]|$)|creator-dashboard(?:[/?#]|$)|my-deals(?:[/?#]|$)|browse-briefs(?:[/?#]|$)|withdrawal(?:[/?#]|$)|kyc(?:[/?#]|$))',
}


def link_audience(link):
    parsed = urlsplit(str(link or ''))
    if parsed.netloc and parsed.hostname not in APP_HOSTS:
        return None
    return next((role for role, pattern in ROLE_PATHS.items() if re.match(pattern, parsed.path)), None)


def audience_filter(role, events):
    if role not in ('creator', 'business'):
        return {}
    other = 'business' if role == 'creator' else 'creator'
    other_label = 'Brand' if other == 'business' else 'Creator'
    own_titles = {e['title'] for e in events.values() if e['to'] != other_label}
    titles = {e['title'] for e in events.values() if e['to'] == other_label} - own_titles
    if other == 'business':
        titles.update({'Private brief sent', 'Creator proposed a new price', 'Creator sent a counteroffer',
                       'Booking accepted - send your brief', 'New bid on your campaign',
                       'Your creator matches are ready', 'Top up to confirm this deal',
                       'Creator responded to your revision request', 'New application received'})
    title_pattern = re.compile(r'^(?:' + '|'.join(re.escape(t) for t in sorted(titles)) + r')$', re.I)
    path = ROLE_PATHS[other]
    link_pattern = re.compile(r'^(?:https?://(?:www\.|app\.)?ugcad\.io)?' + path, re.I)
    # Human admin messages are preserved. Legacy system notices are checked by both
    # their destination and known event titles; new notices carry explicit audience.
    return {'$and': [
        {'audience_role': {'$nin': [other]}},
        {'$or': [
            {'created_by': {'$nin': [None, '', 'system']}},
            {'$and': [{'link': {'$not': link_pattern}}, {'title': {'$not': title_pattern}}]},
        ]},
    ]}
