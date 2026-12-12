import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import chat_import as importer


class DiscordTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'channel.json'
        self.root = dict(id='99', type='Default', content='hello @everyone', author={'nickname': '@Hana'},
                         timestamp='2026-01-01T04:30:00.000-08:00')
        self.reply = dict(self.root, id='102', type='Reply', reference={'messageId': '99', 'channelId': '42'},
                          content='hello back', attachments=[{'url': 'https://invalid'}])
        self.data = {'guild': {'id': '9'}, 'channel': {'id': '42', 'type': 'GuildText', 'name': 'news'},
                     'messages': [self.reply, self.root]}

    def preview(self):
        self.path.write_text(json.dumps(self.data))
        return importer.discord_plan(self.path)

    def test_order_utc_and_offline(self):
        channels, counts = self.preview()
        root, child = channels['42'][1]
        self.assertIn('＠Hana | 2026-01-01 12:30:00.000000 UTC', root.content)
        self.assertNotIn('@', root.content)
        self.assertEqual(child.parent, root.timestamp)
        self.assertNotIn('https', child.content)
        self.assertEqual(counts['messages with omitted attachments'], 1)
        self.assertEqual(channels, self.preview()[0])
        with patch('sys.argv', ['import', str(self.path), '--format', 'discord']), patch.object(importer, 'client') as c:
            importer.main()
            c.assert_not_called()

    def test_dm_group_and_thread_rejected(self):
        for kind in ['DirectText', 'DirectGroupText', 'GuildPrivateThread', 'Unknown']:
            self.data['channel']['type'] = kind
            with self.assertRaises(importer.ImportFailure):
                self.preview()

    def test_orphans_are_never_reparented(self):
        self.reply['reference']['channelId'] = '100'
        self.data['messages'].append(dict(self.reply, id='103', reference={'messageId': '102'}))
        channels, counts = self.preview()
        self.assertEqual(len(channels['42'][1]), 1)
        self.assertEqual(counts['replies without local parent skipped'], 2)

    def test_collisions_are_not_silent(self):
        self.data['messages'].append(dict(self.root, content='not the original'))
        with self.assertRaises(importer.ImportFailure):
            self.preview()
