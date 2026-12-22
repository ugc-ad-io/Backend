from unittest.mock import AsyncMock

import pytest

import server


BRIEF = ('Product: Serum\nBudget: fixed Rs. 1222\n'
         'Commission: platform 20%, total wallet debit Rs. 5899\n'
         '(Rs. 1222 per raw video x 3 videos, editing Rs. 0)\n'
         'Timeline: delivery by 2026-12-24\nMust include: product visible')


def test_creator_sections_hide_accounting_in_every_section_and_keep_the_brand_copy():
    campaign = {'brief_text': BRIEF, 'timeline_budget': BRIEF, 'review_summary': BRIEF}
    creator = str(server.get_brief_sections(campaign, creator_view=True))
    assert all(value not in creator for value in ('1222', '5899', 'Commission', 'Budget'))
    assert '2026-12-24' in creator and 'product visible' in creator
    assert '5899' in str(server.get_brief_sections(campaign))


@pytest.mark.asyncio
async def test_creator_campaign_cleans_legacy_brief_fields_without_mutation(monkeypatch):
    monkeypatch.setattr(server, 'with_creator_deadline', AsyncMock(side_effect=lambda c, _: c))
    campaign = {'id': 'c', 'brief_text': BRIEF, 'campaign_basics': BRIEF, 'timeline_budget': BRIEF, 'review_summary': BRIEF}
    result = await server.scope_campaign_to_creator(campaign, 'creator')
    assert '5899' not in str(result)
    assert campaign['brief_text'] == BRIEF


@pytest.mark.parametrize('identity', [{'sender_id': 'system'}, {'sender_type': 'system'}, {'system_message': True}])
def test_legacy_system_chat_keeps_status_and_removes_brief_without_clipboard_prefix(identity):
    text = server.chat_message_text({**identity, 'message': f'You have been selected!\nCampaign Brief: {BRIEF}'})
    assert text == 'You have been selected!'
    assert server.chat_message_text({**identity, 'message': f'Brief received. The work has started.\n\n{BRIEF}'}) == 'Brief received. The work has started.'


def test_human_chat_is_preserved():
    text = f'Campaign Brief: {BRIEF}'
    assert server.chat_message_text({'sender_id': 'brand', 'message': text}) == text
