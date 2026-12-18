from unittest.mock import Mock

import pytest

import server

PICKUP = {'phone': '08815791234', 'line1': '304 Avenue', 'city': 'Indore', 'state': 'MP', 'pincode': '452010'}


@pytest.mark.parametrize('raw,sent', [
    ('8815791234', '8815791234'), ('08815791234', '8815791234'), ('+91 88157 91234', '8815791234'),
    ('00918815791234', '8815791234'), ('+91 08815791234', '8815791234'), ('9123456789', '9123456789'),
    ('09123456789', '9123456789'), ('9101234567', '9101234567'), ('0881579123', '0881579123'), ('', ''), (None, ''),
])
def test_courier_gets_a_dialable_number(raw, sent):
    assert server.courier_phone(raw) == sent


def reply(body, ok=True):
    r = Mock(ok=ok, content=b'json', status_code=200 if ok else 400)
    r.json.return_value = body
    return r


def test_new_pickup_is_registered_once_with_the_clean_phone(monkeypatch):
    monkeypatch.setattr(server, '_dlv_headers', lambda: {})
    post = Mock(return_value=reply({'success': True}))
    monkeypatch.setattr(server.requests, 'post', post)
    server.delhivery_register_pickup(PICKUP)
    assert post.call_count == 1 and post.call_args.kwargs['json']['phone'] == '8815791234'


@pytest.mark.parametrize('edit', [reply({'success': True}), reply({'error': 'no'}, ok=False), TimeoutError()])
def test_known_pickup_gets_the_corrected_phone_and_never_blocks_booking(monkeypatch, edit):
    monkeypatch.setattr(server, '_dlv_headers', lambda: {})
    post = Mock(side_effect=[reply({'error': 'warehouse already exists'}, ok=False), edit])
    monkeypatch.setattr(server.requests, 'post', post)
    name = server.delhivery_register_pickup(PICKUP)
    assert post.call_args.args[0].endswith('/api/backend/clientwarehouse/edit/')
    assert post.call_args.kwargs['json'] == {'name': name, 'phone': '8815791234'}


@pytest.mark.parametrize('raw', ['8815791234', '08815791234', '+91 88157 91234'])
def test_complete_numbers_are_accepted(raw):
    server.require_dialable_phone(raw)
    assert server.normalize_signup_phone(raw, '+91') == '8815791234'


@pytest.mark.parametrize('raw', ['0940687953', '940687953', '', None])
def test_a_number_missing_its_last_digit_is_refused(raw):
    for check in (server.require_dialable_phone, lambda v: server.normalize_signup_phone(v, '+91')):
        with pytest.raises(server.HTTPException) as error:
            check(raw)
        assert error.value.status_code in (400, 422)
