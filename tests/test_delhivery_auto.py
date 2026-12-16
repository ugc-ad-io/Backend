import ast
import asyncio
import pytest
from pathlib import Path
from typing import Optional
from types import SimpleNamespace
from unittest.mock import AsyncMock


class CourierError(Exception):
    def __init__(self, status_code, detail):
        self.detail = detail


def namespace(shipment, sibling=None):
    tree = ast.parse((Path(__file__).parents[1] / 'server.py').read_text(encoding='utf-8'))
    names = {'generate_saved_shipping_label', 'auto_generate_shipping_label', 'find_shipment_with_brand_details'}
    nodes = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name in names]
    ns = dict(HTTPException=CourierError, find_shipment=AsyncMock(return_value=shipment),
              delhivery_token=lambda: 'configured', shipping_test_mode=lambda: False,
              require_live_shipping=lambda: None, reject_test_shipment_in_live_mode=lambda sh: None,
              ensure_delhivery_pickup=AsyncMock(return_value={}),
              ShipLabelRequest=lambda **kw: kw,
              person_deal_id=lambda c, uid: c['id'] + '~' + uid,
              create_shipping_label=AsyncMock(return_value={'tracking_number': 'AWB123'}),
              shipment_match_filter=AsyncMock(return_value={'creator_id': 'creator-b'}),
              now_iso=lambda: 'now', Optional=Optional,
              db=SimpleNamespace(users=SimpleNamespace(find_one=AsyncMock(return_value={'id': 'brand'})),
                                 shipments=SimpleNamespace(update_one=AsyncMock(return_value=SimpleNamespace(modified_count=1)),
                                                           find_one=AsyncMock(return_value=sibling))))
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'shipping', 'exec'), ns)
    return ns


CAMPAIGN = {'id': 'campaign', 'business_id': 'brand'}
READY = {'pickup_address': {'line1': 'Brand warehouse'},
         'delivery_address': {'line1': 'Confirmed address'},
         'product': {'description': 'Sample', 'weight': 0.5, 'dimensions': {}}}


def test_saved_details_target_correct_creator():
    ns = namespace(READY)
    assert asyncio.run(ns['auto_generate_shipping_label'](CAMPAIGN, 'creator-b'))['tracking_number'] == 'AWB123'
    deal, payload, brand = ns['create_shipping_label'].call_args.args
    assert deal == 'campaign~creator-b'
    assert payload['pickup_address'] == READY['pickup_address']
    assert payload['weight'] == 0.5


def test_missing_confirmation_waits():
    ns = namespace({**READY, 'delivery_address': None})
    assert asyncio.run(ns['auto_generate_shipping_label'](CAMPAIGN, 'creator-b')) is None
    ns['create_shipping_label'].assert_not_called()


def test_test_mode_generates_simulated_label_without_courier_credentials():
    ns = namespace(READY)
    ns['shipping_test_mode'] = lambda: True
    ns['delhivery_token'] = lambda: ''
    assert asyncio.run(ns['auto_generate_shipping_label'](CAMPAIGN, 'creator-b'))['tracking_number'] == 'AWB123'
    ns['create_shipping_label'].assert_awaited_once()


def test_existing_awb_reused():
    ns = namespace({**READY, 'tracking_number': 'EXISTING'})
    assert asyncio.run(ns['generate_saved_shipping_label'](CAMPAIGN, 'creator-b'))['tracking_number'] == 'EXISTING'
    ns['create_shipping_label'].assert_not_called()


def test_rejection_preserves_details_for_retry():
    ns = namespace(READY)
    ns['create_shipping_label'].side_effect = CourierError(502, 'Courier rejected pickup')
    assert asyncio.run(ns['auto_generate_shipping_label'](CAMPAIGN, 'creator-b')) == {'label_error': 'Courier rejected pickup'}
    update = ns['db'].shipments.update_one.call_args.args[1]['$set']
    assert update['label_error'] == 'Courier rejected pickup'
    assert 'pickup_address' not in update


def test_multi_creator_reuses_product_but_requires_own_pickup_confirmation():
    # Brand submitted pickup + product for creator A only; creator B confirmed their address.
    ns = namespace({'delivery_address': {'line1': 'Creator B home'}, 'product': {}}, sibling=READY)
    assert asyncio.run(ns['auto_generate_shipping_label'](CAMPAIGN, 'creator-b')) is None
    ns['create_shipping_label'].assert_not_called()
    details = asyncio.run(ns['find_shipment_with_brand_details']('campaign', 'creator-b'))
    assert details['product']['weight'] == 0.5
    assert not details.get('pickup_address')


def test_missing_creator_address_says_so():
    ns = namespace({**READY, 'delivery_address': None})
    with pytest.raises(CourierError) as err:
        asyncio.run(ns['generate_saved_shipping_label'](CAMPAIGN, 'creator-b'))
    assert 'creator has not confirmed' in err.value.detail


def test_no_brand_details_anywhere_says_so():
    ns = namespace({'delivery_address': {'line1': 'Creator B home'}})
    with pytest.raises(CourierError) as err:
        asyncio.run(ns['generate_saved_shipping_label'](CAMPAIGN, 'creator-b'))
    assert 'brand has not submitted' in err.value.detail
