import asyncio

import server


def test_placeholder_names_have_no_digits_and_are_not_used_as_greetings():
    name = asyncio.run(server.generate_nickname())
    assert name in server.PLACEHOLDER_FIRST_NAMES
    # Random placeholder, old or new style: greet from the email, not the made-up name.
    for nickname in (name, f'{name}42'):
        assert server.first_name_of({'nickname': nickname, 'email': 'monika27soni@x.test'}) == 'Monika'
