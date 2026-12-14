"""Attach explicit campaign/creator context to notifications on every channel."""
import re
from urllib.parse import parse_qs, urlsplit, unquote, urlencode, urlunsplit


async def enrich_notification_context(db, notifications):
    campaigns, users = {}, {}
    contexts = []
    for item in notifications:
        # User-authored links must not become a way to look up another deal's names.
        if item.get('created_by') not in (None, 'system') and not item.get('_context'):
            continue
        ctx = dict(item.pop('_context', None) or {})
        card = ctx.get('card') or {}
        campaign = ctx.pop('campaign', None) or {}
        if campaign.get('id'):
            campaigns[campaign['id']] = campaign
        url = urlsplit(item.get('link') or '')
        query = parse_qs(url.query)
        match = re.search(r'/(?:campaigns?|deals)/([^/]+)', url.path)
        campaign_id = (ctx.get('campaign_id') or item.get('campaign_id') or campaign.get('id') or card.get('deal_id') or (card.get('fields') or {}).get('campaign_id')
                       or (query.get('campaign') or [None])[0]
                       or (unquote(match[1]) if match else None))
        creator_id = ctx.get('creator_id') or item.get('creator_id') or (query.get('creator') or [None])[0]
        if campaign_id and '~' in campaign_id:
            campaign_id, deal_creator = campaign_id.split('~', 1)
            creator_id = creator_id or deal_creator
        contexts.append((item, ctx, campaign_id, creator_id))
    missing = {cid for _, _, cid, _ in contexts if cid and cid not in campaigns}
    if missing:
        for campaign in await db.campaigns.find({'$or': [{'id': {'$in': list(missing)}}, {'deal_id': {'$in': list(missing)}}]},
                {'_id': 0, 'id': 1, 'deal_id': 1, 'title': 1, 'selected_creator': 1, 'selected_creators': 1}).to_list(None):
            campaigns[campaign['id']] = campaign
            if campaign.get('deal_id'):
                campaigns[campaign['deal_id']] = campaign
    ids = {item.get('user_id') for item, _, cid, _ in contexts if cid}
    ids.update(creator for _, _, _, creator in contexts if creator)
    for _, ctx, _, _ in contexts:
        ids.update((ctx.get('card') or {}).get('participants') or [])
    for campaign in campaigns.values():
        ids.update(campaign.get('selected_creators') or [])
        if campaign.get('selected_creator'):
            ids.add(campaign['selected_creator'])
    ids.discard(None)
    if ids:
        for user in await db.users.find({'id': {'$in': list(ids)}},
                {'_id': 0, 'id': 1, 'role': 1, 'nickname': 1, 'full_name': 1, 'profile.full_name': 1}).to_list(None):
            users[user['id']] = user
    for item, ctx, cid, creator_id in contexts:
        campaign = campaigns.get(cid, {})
        title = ctx.get('campaign_title') or item.get('campaign_title') or campaign.get('title') or ((ctx.get('card') or {}).get('fields') or {}).get('campaign_name')
        card_creators = [uid for uid in (ctx.get('card') or {}).get('participants', []) if users.get(uid, {}).get('role') == 'creator']
        if not creator_id and len(card_creators) == 1:
            creator_id = card_creators[0]
        recipient = users.get(item.get('user_id'), {})
        if not creator_id and cid and recipient.get('role') == 'creator':
            creator_id = recipient.get('id')
        creators = [creator_id] if creator_id else list(dict.fromkeys(
            (campaign.get('selected_creators') or []) + ([campaign['selected_creator']] if campaign.get('selected_creator') else [])))
        names = []
        for uid in creators:
            person = users.get(uid, {})
            if person.get('role') != 'creator':
                continue
            name = person.get('full_name') or (person.get('profile') or {}).get('full_name') or person.get('nickname')
            if name and str(name).lstrip('@').split():
                names.append(str(name).lstrip('@').split()[0])
        creator_name = ', '.join(names) or ctx.get('creator_name') or item.get('creator_name')
        if cid:
            item['campaign_id'] = campaign.get('id') or cid
            link = urlsplit(item.get('link') or '')
            if link.path == '/dashboard/business/pending-bids':
                query = parse_qs(link.query)
                query['campaign'] = [item['campaign_id']]
                item['link'] = urlunsplit((link.scheme, link.netloc, link.path, urlencode(query, doseq=True), link.fragment))
        if title:
            item['campaign_title'] = title
        if creator_id:
            item['creator_id'] = creator_id
        if creator_name:
            item['creator_name'] = creator_name
        parts = ([f'Campaign: {title}'] if title else []) + ([f'Creator: {creator_name}'] if creator_name else [])
        if parts:
            # Use separate display context without changing the stored original wording.
            context = ' · '.join(parts)
            item['context_label'] = context
            message = str(item.get('message') or '')
            if context not in message:
                item['message'] = f'{message}\n{context}'.strip()
    return notifications
