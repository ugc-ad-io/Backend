import pytest
from mongomock_motor import AsyncMongoMockClient
import server


def test_card_uses_current_profile_photo_and_retains_other_saved_photos_as_fallbacks():
    media = server.creator_directory_public_view({
        'id': 'creator', 'profile_photo': '/uploads/current.jpg',
        'profile': {'profile_picture': '/uploads/older.jpg', 'avatar_url': '/uploads/alternate.jpg'},
    }, 0)
    assert media['profile_photo'] == '/uploads/current.jpg'
    assert media['profile_photos'] == ['/uploads/current.jpg', '/uploads/older.jpg', '/uploads/alternate.jpg']


def test_bid_preview_reads_same_current_portfolio_as_full_profile():
    media = server.creator_directory_public_view({
        'id': 'creator', 'portfolio': ['/uploads/old.mp4'],
        'profile': {'portfolio_items': [{'videoUrl': '/uploads/current.mp4', 'thumbnail_url': '/uploads/current.jpg'}]},
    }, 0)
    assert media['portfolio_video'] == '/uploads/current.mp4'
    assert media['portfolio_preview'] == '/uploads/current.jpg'


def test_image_entry_does_not_hide_a_later_actual_video():
    media = server.creator_directory_public_view({'id': 'creator', 'profile': {'portfolio_items': [
        {'url': '/uploads/image.jpg'}, {'videoUrl': '/uploads/clip.mp4'},
    ]}}, 0)
    assert media['portfolio_video'] == '/uploads/clip.mp4'


@pytest.mark.asyncio
async def test_bid_enrichment_includes_intro_video_and_avatar_fields(monkeypatch):
    db = AsyncMongoMockClient()['bid_media']
    monkeypatch.setattr(server, 'db', db)
    await db.users.insert_one({'id': 'creator', 'nickname': 'Meet', 'avatar_url': '/uploads/avatar.jpg', 'intro_video': '/uploads/intro.mp4'})
    campaigns = [{'bids': [{'creator_id': 'creator'}]}]
    await server.enrich_bids_with_creator_names(campaigns)
    bid = campaigns[0]['bids'][0]
    assert bid['creator_photo'] == '/uploads/avatar.jpg'
    assert bid['creator_photos'] == ['/uploads/avatar.jpg']
    assert bid['portfolio_video'] == '/uploads/intro.mp4'
