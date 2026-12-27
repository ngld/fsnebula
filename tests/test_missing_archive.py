"""Tests for releases that point at an archive without an UploadedFile record.
Such a release is left out of the repo listing and logged; the others stay.

    python tests/test_missing_archive.py

See tests/common.py for what is needed to run them.
"""
import contextlib
import io
import os
import runpy
import unittest
from unittest import mock

from common import (
    Base, REPO, UPLOADS, app, client, create_mod, make_user, mod_ctl, models, release, sha, upload_small
)

GOOD = b'good archive bytes'
BROKEN = b'broken archive bytes'
OWN_URLS = ['https://example.invalid/a.7z']


class MissingArchive(Base):
    """Two mods with one public release each; the archive of the second one has
    lost its record."""

    def setUp(self):
        super().setUp()
        self.headers = make_user('alice')
        for mid, data in (('goodmod', GOOD), ('brokenmod', BROKEN)):
            upload_small(self.headers, data)
            create_mod(self.headers, mid)
            release(self.headers, mid, '1.0.0', sha(data))
        models.UploadedFile.objects(checksum=sha(BROKEN)).delete()

    def render(self):
        return [item['id'] + ' ' + item['version'] for item in mod_ctl.render_mod_list(list(models.Mod.objects))]


class RenderModList(MissingArchive):
    def test_only_the_broken_release_is_skipped(self):
        with self.assertLogs(app.logger, 'ERROR') as logs:
            self.assertEqual(self.render(), ['goodmod 1.0.0'])
        self.assertEqual(len(logs.output), 1)
        for text in ('brokenmod', '1.0.0', sha(BROKEN)):
            self.assertIn(text, logs.output[0])

    def test_other_releases_of_the_same_mod_stay(self):
        release(self.headers, 'brokenmod', '1.0.1', sha(GOOD))
        with self.assertLogs(app.logger, 'ERROR'):
            self.assertCountEqual(self.render(), ['goodmod 1.0.0', 'brokenmod 1.0.1'])

    def test_archive_without_a_checksum(self):
        # Users in URLS_FOR can release one, with an empty list of urls.
        models.ModRelease.objects(mod='brokenmod').update(set__packages__0__files__0__checksum=None)
        with self.assertLogs(app.logger, 'ERROR'):
            self.assertEqual(self.render(), ['goodmod 1.0.0'])

    def test_duplicate_of_a_missing_record(self):
        # 1.0.1 has the same archive as goodmod, but its own urls for it.
        release(self.headers, 'brokenmod', '1.0.1', sha(GOOD))
        models.ModRelease.objects(version='1.0.1').update(set__packages__0__files__0__urls=OWN_URLS)
        models.UploadedFile.objects(checksum=sha(GOOD)).update_one(set__duplicate_of=sha(BROKEN))
        with self.assertLogs(app.logger, 'ERROR') as logs:
            self.assertEqual(self.render(), ['brokenmod 1.0.1'])
        self.assertEqual(len(logs.output), 2)

    def test_archive_with_its_own_urls_needs_no_record(self):
        models.ModRelease.objects(mod='brokenmod').update(set__packages__0__files__0__urls=OWN_URLS)
        self.assertCountEqual(self.render(), ['goodmod 1.0.0', 'brokenmod 1.0.0'])

    def test_mod_json(self):
        with self.assertLogs(app.logger, 'ERROR'):
            resp = client.get('/api/1/mod/json/brokenmod/1.0.0')
        self.assertEqual(resp.get_json(), {'result': False, 'reason': 'not_found'})

    def test_mod_json_logs_unexpected_errors(self):
        with mock.patch.object(mod_ctl, 'render_mod_list', side_effect=RuntimeError('boom')):
            with self.assertLogs(app.logger, 'ERROR') as logs:
                resp = client.get('/api/1/mod/json/goodmod/1.0.0')
        self.assertEqual(resp.get_json(), {'result': False, 'reason': 'repo_error'})
        self.assertRegex(logs.output[0], r'(?s)Traceback.*RuntimeError: boom')


class Scripts(MissingArchive):
    """The releases made in setUp have already set the "needs update" flag."""

    FLAG = os.path.join(UPLOADS, 'repo_needs_update')
    LOCK = os.path.join(UPLOADS, 'public', 'repo.json.lock')

    def run_script(self, name):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            runpy.run_path(os.path.join(REPO, name))
        return output.getvalue()

    def test_gen_repo_clears_the_flag_on_success(self):
        with self.assertLogs(app.logger, 'ERROR'):
            self.assertIn('Repo update complete.', self.run_script('gen_repo.py'))
        self.assertFalse(os.path.exists(self.FLAG))
        self.assertFalse(os.path.exists(self.LOCK))

    def test_gen_repo_keeps_the_flag_and_shows_the_error_on_failure(self):
        with mock.patch.object(mod_ctl, 'render_mod_list', side_effect=RuntimeError('boom')):
            output = self.run_script('gen_repo.py')
        self.assertIn('Failed to update repository data!', output)
        self.assertRegex(output, r'(?s)Traceback.*RuntimeError: boom')
        self.assertTrue(os.path.exists(self.FLAG))
        self.assertFalse(os.path.exists(self.LOCK))

    def test_gen_repo_releases_the_lock_if_the_flag_cannot_be_removed(self):
        with mock.patch.object(mod_ctl, 'render_mod_list', side_effect=lambda mods: os.unlink(self.FLAG)):
            with self.assertRaises(FileNotFoundError):
                self.run_script('gen_repo.py')
        self.assertFalse(os.path.exists(self.LOCK))

    def test_check_releases(self):
        # A broken private release, and a temporary record that stops goodmod.
        release(self.headers, 'brokenmod', '1.0.1', sha(GOOD))
        models.ModRelease.objects(version='1.0.1').update(
            set__private=True, set__packages__0__files__0__checksum=sha(BROKEN))
        models.UploadedFile.objects(checksum=sha(GOOD)).update_one(set__expires=1)
        with self.assertLogs(app.logger, 'ERROR') as logs:
            self.run_script('check_releases.py')
        skipped = 'ERROR:app:Skipping release %s of mod brokenmod, missing file records: ' + str([sha(BROKEN)])
        self.assertEqual(sorted(line.splitlines()[0] for line in logs.output), [
            'ERROR:app:Failed to render mod goodmod!', skipped % '1.0.0', skipped % '1.0.1'])


if __name__ == '__main__':
    unittest.main()
