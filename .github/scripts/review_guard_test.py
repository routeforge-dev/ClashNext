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

    def test_mac_job_and_artifact_must_share_strategy(self):
        review = Publication(review=True)
        os.environ.pop('MAC_ARTIFACT', None)
        job = 'macOS Direct Edition Notarized DMG'
        self.assertEqual(review.mac_artifact(), (job, 'clashnext-macos-dmg'))
        for strategy in ('adhoc-archive', 'register-device'):
            os.environ['MAC_ARTIFACT'] = strategy
            self.assertEqual(review.mac_artifact(),
                             (f'{job} ({strategy})', f'clashnext-macos-dmg-{strategy}'))
        os.environ['MAC_ARTIFACT'] = 'both'
        with self.assertRaisesRegex(SystemExit, 'Unknown macOS'):
            review.mac_artifact()

    def test_disallow_wrong_build_provenance(self):
        review = Publication(review=True)
        repo = {'id': review.repo_id}
        run = dict(id=1, head_sha=review.commit, head_repository=repo, repository=repo,
                   event='workflow_dispatch', head_branch='main', status='completed', conclusion='success')
        for key, wrong in [('head_sha', 'b' * 40), ('head_repository', {'id': -1}),
                           ('head_branch', 'other'), ('event', 'push'), ('conclusion', 'cancelled')]:
            with self.subTest(key=key), self.assertRaises(SystemExit):
                review.check_run({**run, key: wrong}, 'workflow_dispatch', 'main')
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
