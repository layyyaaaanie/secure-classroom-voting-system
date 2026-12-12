import os
from datetime import datetime
from zoneinfo import ZoneInfo
import streamlit as st
from core import CANDIDATES, VoteError, init_databases, issue_token, submit_vote, get_results

st.set_page_config(page_title='Secure Classroom Voting', page_icon='🗳️')
init_databases()
# Set the deadline before deployment. Default is Dec 5, 2026, 11:59 PM Saudi time.
DEADLINE = datetime.fromisoformat(os.getenv('VOTING_DEADLINE', '2026-12-05T23:59:00+03:00'))
if DEADLINE.tzinfo is None:
    st.error('VOTING_DEADLINE must contain a timezone offset')
    st.stop()
st.title('🗳️ Secure Classroom Voting')
st.caption(f'Voting closes: {DEADLINE:%Y-%m-%d %H:%M %Z%z}')
student, vote, admin = st.tabs(['Get voting token', 'Cast vote', 'Admin results'])
with student:
    st.write('Sign in with a demo student account to receive one voting token.')
    with st.form('login'):
        username = st.text_input('Username')
        password = st.text_input('Password', type='password')
        login = st.form_submit_button('Get token')
    if login:
        try:
            if datetime.now(DEADLINE.tzinfo) >= DEADLINE:
                raise VoteError('Voting is closed')
            token = issue_token(username, password)
            st.success('Token issued. Copy it now; it cannot be retrieved later.')
            st.code(token)
        except (VoteError, ValueError) as e:
            st.error(str(e))
with vote:
    with st.form('ballot'):
        token = st.text_input('Voting token', type='password')
        candidate = st.radio('Select one candidate', CANDIDATES)
        confirmed = st.checkbox('I confirm my selection')
        cast = st.form_submit_button('Submit encrypted vote')
    if cast:
        if not confirmed:
            st.warning('Confirm your selection first')
        else:
            try:
                submit_vote(token, candidate, DEADLINE)
                st.success('Vote encrypted and recorded successfully!')
            except VoteError as e:
                st.error(str(e))
with admin:
    st.write('Results are available only after voting closes.')
    admin_secret = st.text_input('Admin password', type='password')
    if st.button('Decrypt and count votes'):
        expected = os.getenv('VOTING_ADMIN_PASSWORD')
        if not expected:
            st.error('Set VOTING_ADMIN_PASSWORD environment variable first.')
        else:
            import hmac
            try:
                counts, winners = get_results(DEADLINE, admin_authorized=hmac.compare_digest(admin_secret, expected))
                st.bar_chart(counts)
                st.write('Counts:', counts)
                st.success('Winner: ' + ', '.join(winners) if len(winners) == 1 else ('Tie: ' + ', '.join(winners) if winners else 'No votes'))
            except VoteError as e:
                st.error(str(e))
