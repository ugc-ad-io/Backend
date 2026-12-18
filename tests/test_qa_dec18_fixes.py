"""18 Dec QA: new banner must show, delivery date must reach the creator, pincode backup."""
import asyncio
import io
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException, UploadFile
from starlette.datastructures import Headers

import server

CREATOR = {'id': 'creator', 'role': 'creator'}


def live(monkeypatch, package=None, error=None):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'false')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'token')
    reply = Mock()
    reply.json.return_value = {'ShipmentData': [{'Shipment': package}]}
    get = Mock(return_value=reply, side_effect=error)
    monkeypatch.setattr(server.requests, 'get', get)
    monkeypatch.setattr(server, 'shipment_match_filter', AsyncMock(return_value={'campaign_id': 'c', 'creator_id': 'creator'}))
    save = AsyncMock()
    monkeypatch.setattr(server, 'db', SimpleNamespace(shipments=SimpleNamespace(update_one=save)))
    return get, save


def shipment(**kw):
    return {'courier_name': 'Delhivery', 'tracking_number': '123', 'status': 'in_transit', 'courier_status': 'in_transit', **kw}


def sync(doc):
    asyncio.run(server.sync_courier('c', 'creator', doc))
    return doc


def test_each_banner_upload_gets_its_own_url(monkeypatch, tmp_path):
    monkeypatch.setenv('UPLOAD_DIR', str(tmp_path))
    monkeypatch.setattr(server, 'persist_file', lambda content, name, **kw: kw['public_path'])
    save = AsyncMock()
    monkeypatch.setattr(server, 'db', SimpleNamespace(users=SimpleNamespace(update_one=save)))

    def upload():
        file = UploadFile(io.BytesIO(b'img'), filename='a.png', headers=Headers({'content-type': 'image/png'}))
        return asyncio.run(server.upload_profile_banner(file, CREATOR))['banner']
    first, second = upload(), upload()
    assert first != second and second.endswith('.png')
    assert save.call_args.args[1]['$set']['banner'] == second


@pytest.mark.parametrize('package, day', [
    ({'ExpectedDeliveryDate': '2026-12-21T18:30:00', 'PromisedDeliveryDate': '2026-12-23T23:59:59'}, '2026-12-21'),
    ({'ExpectedDeliveryDate': None, 'PromisedDeliveryDate': '2026-12-23T23:59:59'}, '2026-12-23'),
])
def test_courier_date_is_saved_and_reaches_the_deal(monkeypatch, package, day):
    _, save = live(monkeypatch, {**package, 'Status': {'Status': 'In Transit'}})
    doc = sync(shipment())
    expected = f'{day}T23:59:59+05:30'
    written = save.call_args.args[1]['$set']
    assert written['expected_delivery_at'] == written['expected_delivery'] == expected
    assert 'status' not in written                      # unchanged status is not rewritten
    assert server.normalize_shipment({'requires_shipment': True}, doc)['expected_delivery_at'] == expected


def test_missing_date_keeps_the_one_ops_entered(monkeypatch):
    _, save = live(monkeypatch, {'ExpectedDeliveryDate': '', 'Status': {'Status': 'Delivered'}})
    doc = sync(shipment(expected_delivery_at='2026-12-20'))
    assert doc['expected_delivery_at'] == '2026-12-20'
    assert doc['status'] == doc['courier_status'] == 'delivered' and doc['delivered_at']
    assert save.call_args.args[0]['status'] == 'in_transit'   # never overwrites a newer status


def test_courier_down_changes_nothing_but_waits_before_retrying(monkeypatch):
    get, save = live(monkeypatch, error=OSError('down'))
    doc = sync(shipment())
    assert set(save.call_args.args[1]['$set']) == {'courier_synced_at'}
    sync(doc)
    assert get.call_count == 1


@pytest.mark.parametrize('doc', [None, {}, shipment(status='delivered'), shipment(status='received'),
                                 shipment(courier_name='BlueDart'), shipment(tracking_number=None)])
def test_nothing_to_track_makes_no_courier_call(monkeypatch, doc):
    get, save = live(monkeypatch, {})
    sync(doc)
    get.assert_not_called()
    save.assert_not_called()


def test_creator_campaign_page_refreshes_the_courier(monkeypatch):
    live(monkeypatch, {'ExpectedDeliveryDate': '2026-12-21', 'Status': {'Status': 'In Transit'}})
    context = {'campaign': {'id': 'c', 'status': 'in_progress'}, 'creator': {'id': 'creator'}, 'shipment': shipment()}
    monkeypatch.setattr(server, 'get_deal_context', AsyncMock(return_value=context))
    monkeypatch.setattr(server, 'build_deal_response', AsyncMock(side_effect=lambda ctx, user: ctx['shipment']))
    assert asyncio.run(server.get_single_deal('c', CREATOR))['expected_delivery_at'].startswith('2026-12-21')


def pin(monkeypatch, delhivery, india_post):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'false')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'token')

    def get(url, **kw):
        body = india_post if 'postalpincode' in url else delhivery
        if body is None:
            raise OSError('down')
        assert 'postalpincode' not in url or list(kw['headers']) == ['User-Agent']   # never send our courier token there
        return Mock(json=Mock(return_value=body))
    monkeypatch.setattr(server.requests, 'get', get)
    return server.lookup_pincode('400701', CREATOR)


@pytest.mark.parametrize('delhivery', [None, {'delivery_codes': []}])
def test_pincode_falls_back_to_india_post(monkeypatch, delhivery):
    post = [{'Status': 'Success', 'PostOffice': [{'District': 'Thane', 'State': 'Maharashtra'}]}]
    assert pin(monkeypatch, delhivery, post) == {'city': 'Thane', 'state': 'Maharashtra'}


@pytest.mark.parametrize('india_post, code', [([{'Status': 'Error', 'PostOffice': None}], 404), (None, 502)])
def test_pincode_unknown_is_not_confused_with_an_outage(monkeypatch, india_post, code):
    with pytest.raises(HTTPException) as err:
        pin(monkeypatch, {'delivery_codes': []}, india_post)
    assert err.value.status_code == code
