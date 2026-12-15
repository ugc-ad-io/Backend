"""Read-only brand display facts shared by campaign lists and detail responses."""
from collections import defaultdict
import asyncio


async def enrich_brand_progress(db, campaigns):
    if not campaigns:
        return
    fixed_statuses = {'draft', 'pending_approval', 'rejected', 'paused', 'cancelled',
                      'banned', 'awaiting_brand_confirmation', 'completed'}
    ids = [c['id'] for c in campaigns if c.get('id') and c.get('status') not in (fixed_statuses - {'completed'})
           and (c.get('selected_creators') or c.get('selected_creator'))]
    query = {'campaign_id': {'$in': ids}}
    works, escrows, shipments = await asyncio.gather(
        db.work_submissions.find(query, {'_id': 0, 'campaign_id': 1, 'creator_id': 1,
            'status': 1, 'submitted_at': 1, 'created_at': 1}).to_list(10000),
        db.escrow.find(query, {'_id': 0, 'campaign_id': 1, 'creator_id': 1,
            'status': 1, 'payout_status': 1, 'created_at': 1}).to_list(10000),
        db.shipments.find(query, {'_id': 0, 'campaign_id': 1, 'creator_id': 1,
            'status': 1, 'courier_status': 1, 'shipped_at': 1}).to_list(10000),
    ) if ids else ([], [], [])
    grouped = []
    for rows in (works, escrows, shipments):
        by_campaign = defaultdict(list)
        for row in rows:
            by_campaign[row.get('campaign_id')].append(row)
        grouped.append(by_campaign)
    for c in campaigns:
        hired = c.get('selected_creators') or ([c['selected_creator']] if c.get('selected_creator') else [])
        hired = [str(v) for v in hired]
        # Each creator enters the process when their own hire is funded.
        # Campaign work_started_at belongs to the first hire only.
        c['creator_started_at'] = {}
        for creator in hired:
            dates = [e['created_at'] for e in grouped[1][c['id']]
                     if e.get('created_at') and (str(e.get('creator_id') or '') == creator
                     or (len(hired) == 1 and not e.get('creator_id') and e.get('status') in {'held', 'released'}))]
            if dates:
                c['creator_started_at'][creator] = min(dates)
        status = c.get('status')
        required = bool(c.get('requires_shipment') or c.get('shipment_required') or c.get('shipment_option') == 'yes')
        c['requires_shipment'] = required
        if status in {'draft', 'pending_approval', 'rejected', 'paused', 'cancelled', 'banned', 'awaiting_brand_confirmation'}:
            c['progress_stage'] = 0
            continue
        if status == 'completed':
            c['progress_stage'] = 5
            continue
        if not hired:
            c['progress_stage'] = 1 if c.get('bids') else 0
            continue
        stages = []
        for creator in hired:
            def own(row):
                return row.get('campaign_id') == c['id'] and (str(row.get('creator_id') or '') == creator or (len(hired) == 1 and not row.get('creator_id')))
            escrow = next((e for e in grouped[1][c['id']] if own(e) and (e.get('status') == 'released' or e.get('payout_status') == 'released')), None)
            work = max((w for w in grouped[0][c['id']] if own(w)), key=lambda w: str(w.get('submitted_at') or w.get('created_at') or ''), default=None)
            shipped = any(own(s) and (s.get('shipped_at') or s.get('status') in {'shipped', 'in_transit', 'delivered', 'received'} or s.get('courier_status') in {'shipped', 'in_transit', 'delivered'}) for s in grouped[2][c['id']])
            if escrow:
                stage = 5
            elif work:
                stage = 4 if work.get('status') not in {'revision_requested', 'rejected'} else 3
            elif status == 'work_submitted' and len(hired) == 1:
                stage = 4
            else:
                stage = 2 if required and not shipped else 3
            stages.append(stage)
        # Open hiring slots still need a creator even if an existing creator has finished.
        if len(hired) < max(1, int(c.get('creators_wanted') or 1)) and not c.get('hiring_closed_at'):
            stages.append(1)
        c['progress_stage'] = min(stages)
        c['brand_status'] = 'completed' if min(stages) == 5 else 'work_submitted' if min(stages) == 4 else 'active' if min(stages) < 2 else 'in_progress'
        c['status'] = c['brand_status']


async def enrich_wallet_context(db, transactions, campaigns):
    by_id = {c['id']: c for c in campaigns}
    for t in transactions:
        campaign = by_id.get(t.get('campaign_id') or t.get('reference')) or {}
        hired = campaign.get('selected_creators') or ([campaign['selected_creator']] if campaign.get('selected_creator') else [])
        # Older campaign-wide ledger rows can be attributed safely only for a single creator.
        if not t.get('creator_id') and len(hired) == 1:
            t['creator_id'] = hired[0]
    creator_ids = {t.get('creator_id') for t in transactions if t.get('creator_id')}
    creators = await db.users.find({'id': {'$in': list(creator_ids)}}, {'_id': 0, 'id': 1, 'nickname': 1, 'full_name': 1}).to_list(10000) if creator_ids else []
    names = {c['id']: c.get('nickname') or c.get('full_name') or 'Creator' for c in creators}
    for t in transactions:
        campaign = by_id.get(t.get('campaign_id') or t.get('reference'))
        if campaign:
            t['campaign_id'] = campaign['id']
            t['campaign_title'] = campaign.get('title') or 'Untitled campaign'
        if t.get('creator_id'):
            t['creator_name'] = names.get(t['creator_id'], t.get('creator_name') or 'Creator')
