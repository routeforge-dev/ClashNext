"""Exercise the read-only distribution review boundary without signing or uploading."""
import os
from pathlib import Path
import runpy
import unittest

Publication = runpy.run_path(str(Path(__file__).with_name('test_prerelease.py')))['Publication']


class ReviewGuard(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.environ.update, os.environ.copy())
        self.addCleanup(os.environ.clear)
        os.environ.update(GITHUB_REF='refs/heads/main', RELEASE_COMMIT='a' * 40,
                          GITHUB_SHA='a' * 40, MAC_RUN_ID='1', IOS_RUN_ID='2', HARMONY_RUN_ID='3')
        os.environ.pop('RELEASE_TAG', None)

    def test_review_cannot_publish(self):
        review = Publication(review=True)
        with self.assertRaisesRegex(SystemExit, 'cannot publish'):
            review.publish(Path('not-a-release'))

    def test_rejects_other_sha_or_ref(self):
        os.environ['RELEASE_COMMIT'] = 'b' * 40
        with self.assertRaisesRegex(SystemExit, 'dispatched main SHA'):
            Publication(review=True)
        os.environ['RELEASE_COMMIT'] = os.environ['GITHUB_SHA']
        os.environ['GITHUB_REF'] = 'refs/heads/other'
        with self.assertRaisesRegex(SystemExit, 'on main'):
            Publication(review=True)

    def test_rejects_missing_commit_and_run(self):
        os.environ['RELEASE_COMMIT'] = ''
        with self.assertRaisesRegex(SystemExit, 'full lowercase commit'):
            Publication(review=True)
        os.environ['RELEASE_COMMIT'] = os.environ['GITHUB_SHA']
        os.environ['IOS_RUN_ID'] = ''
        with self.assertRaisesRegex(SystemExit, 'numeric distribution'):
            Publication(review=True)


if __name__ == '__main__':
    unittest.main()
