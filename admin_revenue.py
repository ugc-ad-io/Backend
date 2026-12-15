"""Build the revenue summary and its matching, signed transaction ledger."""

def revenue_report(period, commissions, transactions, escrows, brand_penalties):
    ledger = []

    def add(source, kind, amount, timestamp=None, suffix=''):
        ledger.append({
            'id': f"{kind}:{source.get('id', '')}{suffix}",
            'type': kind, 'amount': round(float(amount or 0), 2),
            'created_at': timestamp or source.get('created_at'),
            'campaign_id': source.get('campaign_id'),
            'reference': source.get('escrow_id') or source.get('reference_id') or source.get('id'),
        })

    for row in commissions:
        add(row, 'commission', row.get('total_commission', 0))
    for row in transactions:
        description = f"{row.get('purpose', '')} {row.get('type', '')} {row.get('note', '')}".lower()
        if 'listing' not in description and 'campaign_fee' not in description:
            continue
        refunded = row.get('direction') == 'refund' or row.get('status') == 'refunded' or row.get('refunded')
        if refunded:
            add(row, 'listing_refund', -abs(float(row.get('amount') or 0)))
        elif row.get('status') in (None, 'success', 'completed'):
            add(row, 'listing_fee', row.get('amount'))
    for row in escrows:
        retained = max(float(row.get('penalty_amount') or 0) - float(row.get('penalty_brand_credit') or 0), 0)
        if retained:
            add(row, 'penalty', retained, row.get('released_at'))
    for row in brand_penalties:
        add(row, 'penalty', row.get('amount'), suffix=':brand')

    ledger.sort(key=lambda row: row.get('created_at') or '', reverse=True)
    totals = {kind: round(sum(row['amount'] for row in ledger if row['type'] == kind), 2)
              for kind in ('commission', 'listing_fee', 'listing_refund', 'penalty')}
    return {'period': period, 'commission': totals['commission'],
            'listing_fees': totals['listing_fee'], 'refunded_listing_fees': -totals['listing_refund'],
            'penalties': totals['penalty'], 'net': round(sum(totals.values()), 2), 'ledger': ledger}
