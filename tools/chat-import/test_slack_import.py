import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4
import zipfile

import chat_import as importer


class ImportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'example.zip'
        self.community = str(uuid4())
        self.target = str(uuid4())
        self.mapping = {'C1': self.target}
        self.info = {'id': self.community, 'visibility': 'private', 'joined': True}
        self.visible = [{'communityId': self.community, 'kind': 'text', 'id': self.target}]
        with zipfile.ZipFile(self.path, 'w') as archive:
            archive.writestr('channels.json', json.dumps([
                {'name': 'general', 'id': 'C1'}, {'name': 'other', 'id': 'C2'},
                {'name': 'D123', 'id': 'D123'}]))
            archive.writestr('users.json', json.dumps([{'id': 'U1', 'profile': {'display_name': '@Sam'}}]))
            archive.writestr('D123/2020-01-01.json', 'not parsed')
            archive.writestr('../escape', 'never extracted')
            archive.writestr('general/2020-01-01.json', json.dumps([
                {'type': 'message', 'ts': '2', 'thread_ts': '1.1', 'text': 'reply'},
                {'type': 'message', 'user': 'U1', 'ts': '1.100000', 'files': [{'url': 'https://invalid'}],
                 'text': '<@U1> @everyone <!here>' + 'x' * 4100},
                {'type': 'message', 'ts': '3', 'thread_ts': '0', 'text': 'orphan'},
                {'type': 'message', 'subtype': 'message_deleted'}]))
        self.channels, self.counts = importer.plan(self.path)

    def test_preview(self):
        self.assertEqual(set(self.channels), {'C1', 'C2'})
        parent, reply = self.channels['C1'][1]
        self.assertIn('＠Sam | 1970-01-01 00:00:01.100000 UTC', parent.content)
        self.assertNotIn('@', parent.content)
        self.assertNotIn('<!', parent.content)
        self.assertEqual(len(parent.content), 4000)
        self.assertEqual(reply.parent, parent.timestamp)
        self.assertEqual(self.counts['messages with omitted attachments'], 1)
        self.assertEqual(self.counts['replies without earlier root skipped'], 1)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_offline_default(self):
        with patch('sys.argv', ['cli', str(self.path), '--map', 'C1=' + self.target]), \
                patch.object(importer, 'client') as client:
            importer.main()
            client.assert_not_called()

    def test_preflight_all_targets(self):
        request = Mock(side_effect=[self.info, self.visible])
        with self.assertRaises(importer.ImportFailure):
            importer.replay(request, self.community, dict(self.mapping, C2=str(uuid4())), self.channels)
        self.assertEqual(request.call_count, 2)

    def test_visibility_change(self):
        request = Mock(side_effect=[self.info, self.visible, dict(self.info, visibility='public')])
        with self.assertRaises(importer.ImportFailure):
            importer.replay(request, self.community, self.mapping, self.channels)
        self.assertTrue(all(len(call.args) == 1 for call in request.call_args_list))

    def test_resume_after_lost_response(self):
        saved = {}
        bodies = []

        def request(path, body=None):
            if body is None:
                return self.visible if path.endswith('/channels') else self.info
            self.assertEqual(path, f'channels/{self.target}/messages')
            bodies.append(body)
            nonce = body['clientNonce']
            self.assertEqual(len(nonce.encode()), 64)
            item = saved.setdefault(nonce, {'id': str(uuid4()), 'channelId': self.target})
            if len(bodies) == 1:
                raise TimeoutError
            return item

        with self.assertRaises(TimeoutError):
            importer.replay(request, self.community, self.mapping, self.channels)
        for _ in range(2):
            importer.replay(request, self.community, self.mapping, importer.plan(self.path)[0])
        self.assertEqual(len(saved), 2)
        self.assertEqual(set(bodies[0]), {'content', 'clientNonce'})
        self.assertEqual(bodies[-1]['replyToId'], saved[bodies[0]['clientNonce']]['id'])

    def test_no_redirect(self):
        with patch.dict(os.environ, KACHD_TOKEN='synthetic'), \
                patch.object(importer.http.client, 'HTTPConnection') as connection:
            connection.return_value.getresponse.return_value.status = 302
            with self.assertRaises(importer.ImportFailure):
                importer.client(8080)('communities/' + self.community)
            connection.assert_called_once_with('127.0.0.1', 8080, timeout=30)
            self.assertEqual(connection.return_value.request.call_count, 1)
