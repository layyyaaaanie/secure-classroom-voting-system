import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
import core
from cryptography.exceptions import InvalidTag

class VotingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patchers = [patch.object(core, 'AUTH_DB', Path(self.temp.name)/'a.db'), patch.object(core, 'VOTE_DB', Path(self.temp.name)/'v.db'), patch.object(core, 'KEY_FILE', Path(self.temp.name)/'key')]
        for p in self.patchers: p.start()
        core.init_databases()
        core.add_student('alice', 'password123')
        self.deadline = datetime.now(timezone.utc) + timedelta(hours=1)
    def tearDown(self):
        for p in self.patchers: p.stop()
        self.temp.cleanup()
    def test_success_and_counts(self):
        t = core.issue_token('alice', 'password123')
        self.assertTrue(core.validate_token(t))
        core.submit_vote(t, 'Sara', self.deadline)
        self.assertFalse(core.validate_token(t))
        counts, winners = core.get_results(self.deadline, True, self.deadline + timedelta(seconds=1))
        self.assertEqual(counts['Sara'], 1)
        self.assertEqual(winners, ['Sara'])
    def test_invalid_token(self):
        with self.assertRaises(core.VoteError): core.submit_vote('fake', 'Sara', self.deadline)
    def test_duplicate(self):
        t = core.issue_token('alice', 'password123')
        core.submit_vote(t, 'Sara', self.deadline)
        with self.assertRaises(core.VoteError): core.submit_vote(t, 'Lina', self.deadline)
    def test_one_token_per_student(self):
        core.issue_token('alice', 'password123')
        with self.assertRaises(core.VoteError): core.issue_token('alice', 'password123')
    def test_late_vote(self):
        t = core.issue_token('alice', 'password123')
        with self.assertRaises(core.VoteError): core.submit_vote(t, 'Sara', self.deadline, self.deadline)
    def test_results_before_deadline(self):
        with self.assertRaises(core.VoteError): core.get_results(self.deadline, True)
    def test_unauthorized_results(self):
        with self.assertRaises(core.VoteError): core.get_results(self.deadline, False, self.deadline + timedelta(seconds=1))
    def test_concurrent_same_token(self):
        t = core.issue_token('alice', 'password123')
        def try_vote(_):
            try:
                core.submit_vote(t, 'Nora', self.deadline)
                return True
            except core.VoteError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(try_vote, range(2)))
        self.assertEqual(outcomes.count(True), 1)
        with core.connect(core.VOTE_DB) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM votes').fetchone()[0], 1)
    def test_no_identity_in_votes(self):
        t = core.issue_token('alice', 'password123')
        core.submit_vote(t, 'Sara', self.deadline)
        with core.connect(core.VOTE_DB) as db:
            self.assertEqual([r[1] for r in db.execute('PRAGMA table_info(votes)')], ['id', 'nonce', 'ciphertext'])


    def test_invalid_candidate(self):
        t = core.issue_token('alice', 'password123')
        with self.assertRaises(core.VoteError):
            core.submit_vote(t, 'Unknown Candidate', self.deadline)

    def test_tampered_ciphertext_is_rejected(self):
        t = core.issue_token('alice', 'password123')
        core.submit_vote(t, 'Sara', self.deadline)
        with core.connect(core.VOTE_DB) as db:
            row_id, ciphertext = db.execute('SELECT id,ciphertext FROM votes').fetchone()
            damaged = bytearray(ciphertext)
            damaged[-1] ^= 1
            db.execute('UPDATE votes SET ciphertext=? WHERE id=?', (bytes(damaged), row_id))
        with self.assertRaises(InvalidTag):
            core.get_results(self.deadline, True, self.deadline + timedelta(seconds=1))

    def test_tie_result(self):
        core.add_student('bob', 'password456')
        core.submit_vote(core.issue_token('alice', 'password123'), 'Sara', self.deadline)
        core.submit_vote(core.issue_token('bob', 'password456'), 'Lina', self.deadline)
        counts, winners = core.get_results(self.deadline, True, self.deadline + timedelta(seconds=1))
        self.assertEqual(counts, {'Sara': 1, 'Lina': 1, 'Nora': 0})
        self.assertEqual(winners, ['Sara', 'Lina'])   # more than one winner = tie

    def test_no_votes(self):
        counts, winners = core.get_results(self.deadline, True, self.deadline + timedelta(seconds=1))
        self.assertEqual(sum(counts.values()), 0)
        self.assertEqual(winners, [])

if __name__ == '__main__': unittest.main()
