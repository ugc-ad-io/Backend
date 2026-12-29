import asyncio

import pytest
from fastapi import BackgroundTasks, HTTPException
from mongomock_motor import AsyncMongoMockClient

import server

ADMIN = {'id': 'a', 'role': 'admin'}


def run(monkeypatch, channel, key='k'):
    db = AsyncMongoMockClient()['t']
    sent = []

    async def fake_send(to, subject, document, text=None):
        sent.append((to, document))
        return {'id': '1'}

    async def go():
        await db.users.insert_many([
            {'id': 'c', 'role': 'creator', 'email': 'c@x.test'},
            {'id': 'b', 'role': 'business', 'email': 'b@x.test'},
            {'id': 'n', 'role': 'creator'},
        ])
        tasks = BackgroundTasks()
        data = server.BroadcastNotification(title='Hi <b>', message='Body', target_roles=['creator'], channel=channel)
        result = await server.broadcast_notification(data, tasks, ADMIN)
        await tasks()
        return result, await db.in_app_notifications.count_documents({})

    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'send_email', fake_send)
    monkeypatch.setenv('RESEND_API_KEY', key)
    return (*asyncio.run(go()), sent)


@pytest.mark.parametrize('channel, bell, mails', [('notification', 2, 0), ('email', 0, 1), ('both', 2, 1)])
def test_channel_picks_bell_email_or_both(monkeypatch, channel, bell, mails):
    result, stored, sent = run(monkeypatch, channel)
    assert stored == bell
    assert [to for to, _ in sent] == ['c@x.test'] * mails
    assert all('Hi &lt;b&gt;' in document for _, document in sent)


def test_email_without_mail_setup_sends_nothing(monkeypatch):
    with pytest.raises(HTTPException) as error:
        run(monkeypatch, 'both', key='')
    assert error.value.status_code == 503
