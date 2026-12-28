"""Route operational alerts to the capability and marketplace scope that owns them."""
import admin_caps


def notification_capability(title='', link=None):
    value = f'{title} {link or ""}'.lower()
    for terms, cap in [
        (('/admin/sales',), 'manage_sales'),
        (('support ticket', '/admin/support'), 'manage_support'),
        (('kyc',), 'manage_kyc'),
        (('gst',), 'manage_gst'),
        (('shipping', 'shipment', '/admin/shipping'), 'manage_shipping'),
        (('dispute', 'damage', '/admin/disputes', 'revision limit'), 'rule_disputes'),
        (('editing queue', '/admin/editing'), 'manage_deals'),
        (('withdraw', 'payout', 'finance', 'reserve', 'wallet', 'payment'), 'view_financials'),
        (('policy', 'strike', 'chat', 'content report', 'user report', '/admin/flagged', 'action cards only', 'account suspended', 'spot-check', 'invitations', 'low ratings'), 'content_moderation'),
        (('campaign', 'brief', 'shortlist', 'script', '/admin/match'), 'manage_briefs'),
        (('application', 'approval', 'profile'), 'review_applications'),
        (('role', 'staff', 'team'), 'manage_roles'),
    ]:
        if any(term in value for term in terms):
            return cap
    return 'manage_roles'


def notification_scope(title=''):
    title = title.lower()
    if notification_capability(title) == 'manage_briefs':
        return 'business'
    if 'kyc' in title or ('creator' in title and 'brand' not in title):
        return 'creator'
    if 'gst' in title or ('brand' in title and 'creator' not in title):
        return 'business'
    return None


def notification_destination(notification):
    cap = notification.get('required_capability') or notification_capability(notification.get('title', ''), notification.get('link'))
    defaults = {
        'manage_sales': '/dashboard/admin/sales',
        'manage_support': '/dashboard/admin/support', 'manage_briefs': '/dashboard/admin/campaigns',
        'manage_kyc': '/dashboard/admin/kyc', 'manage_gst': '/dashboard/admin/gst',
        'review_applications': '/dashboard/admin/applications', 'manage_shipping': '/dashboard/admin/shipping',
        'manage_deals': '/dashboard/admin/deals', 'rule_disputes': '/dashboard/admin/disputes',
        'view_financials': '/dashboard/admin/financials', 'content_moderation': '/dashboard/admin/flagged',
        'manage_roles': '/dashboard/admin/roles', 'edit_settings': '/dashboard/admin/settings',
    }
    link = notification.get('link') or ''
    if link.startswith('/admin/'):
        link = '/dashboard' + link
    # Resume requests are acted on in All Campaigns, not the Briefs queue. Covers already-sent ones.
    if notification.get('title') == 'Campaign resume requested' and link.startswith('/dashboard/admin/campaigns/'):
        return '/dashboard/admin/all-campaigns?campaign=' + link.rsplit('/', 1)[1]
    # Old alerts sometimes pointed at campaign-detail routes that do not exist in admin.
    if link.startswith('/dashboard/admin/campaigns/') or link.startswith('/dashboard/admin/match'):
        return defaults.get(cap, '/dashboard/admin')
    return link if link.startswith('/dashboard/admin/') else defaults.get(cap, '/dashboard/admin')


def admin_can_receive(user, notification):
    if user.get('role') != 'admin':
        return False
    cap = notification.get('required_capability') or notification_capability(notification.get('title', ''), notification.get('link'))
    if not admin_caps.can(user, cap, 'view'):
        return False
    scope = admin_caps.scope_of(user)
    target = notification.get('audience_scope') or notification_scope(notification.get('title', ''))
    # Unknown marketplace scope is visible only to staff with all-user access.
    return scope == 'all' or target == scope
