"""Preview a local Slack or Discord export or replay mapped channels into private Kachd."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
from uuid import UUID
import warnings
import zipfile


class ImportFailure(Exception):
    pass


@dataclass
class Message:
    timestamp: str
    parent: str
    content: str
    nonce: str


def records(archive, member):
    if member.file_size > 32 * 1024**2:
        raise ImportFailure('JSON member exceeds 32 MiB')
    rows = json.loads(archive.read(member))
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ImportFailure('Expected a Slack JSON array of objects')
    return rows


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,6})?', value):
        raise ImportFailure('Invalid Slack timestamp')
    seconds, _, fraction = value.partition('.')
    return seconds.zfill(10) + '.' + fraction.ljust(6, '0')


def render(row, users, channel, counts):
    if row.get('type') != 'message' or row.get('subtype') not in (
            None, 'bot_message', 'file_share', 'thread_broadcast', 'reply_broadcast'):
        counts['unsupported events skipped'] += 1
        return
    text = row.get('text', '').strip()
    if row.get('files') or row.get('attachments'):
        counts['messages with omitted attachments'] += 1
        text += '\n[attachments omitted]'
    if not text:
        counts['empty messages skipped'] += 1
        return
    stamp = timestamp(row['ts'])
    parent = timestamp(row.get('thread_ts', stamp))
    user = users.get(row.get('user'), {})
    profile = user.get('profile') or row.get('user_profile') or {}
    name = (profile.get('display_name') or profile.get('real_name') or user.get('real_name')
            or user.get('name') or row.get('username') or (row.get('bot_profile') or {}).get('name')
            or row.get('user') or row.get('bot_id') or 'Unknown')
    name = ' '.join(name.split())[:200] or 'Unknown'
    date = datetime.fromtimestamp(int(stamp[:10]), timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    content = f'[Slack | {name} | {date}.{stamp[11:]} UTC]\n{text.strip()}'
    nonce = hashlib.sha256(f'slack:{channel}:{stamp}'.encode()).hexdigest()
    return Message(stamp, parent, sanitize(content, counts), nonce)


def sanitize(content, counts):
    content = content.replace('@', '＠').replace('<!', '＜!').replace('\x00', '�')
    content.encode('utf-8')
    if len(content) > 4000:
        counts['messages truncated'] += 1
        suffix = '\n[truncated]'
        content = content[:4000 - len(suffix)] + suffix
    return content


def plan(path):
    counts = Counter()
    result = {}
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(set(archive.namelist())) != len(members):
            raise ImportFailure('Duplicate ZIP paths')
        if sum(member.file_size for member in members if member.filename.endswith('.json')) > 256 * 1024**2:
            raise ImportFailure('JSON total exceeds 256 MiB')
        if 'channels.json' not in archive.namelist():
            raise ImportFailure('Expected channels.json at ZIP root')
        users = {}
        if 'users.json' in archive.namelist():
            users = {user['id']: user for user in records(archive, archive.getinfo('users.json'))}
        else:
            counts['missing users.json; using inline names or IDs'] += 1
        excluded = set()
        for manifest in ('dms.json', 'mpims.json', 'groups.json'):
            if manifest in archive.namelist():
                for entry in records(archive, archive.getinfo(manifest)):
                    excluded.update((entry.get('id'), entry.get('name')))
        days = defaultdict(list)
        for member in members:
            match = re.fullmatch(r'([^/]+)/[0-9]{4}-[0-9]{2}-[0-9]{2}\.json', member.filename)
            if match:
                days[match[1]].append(member)
        names = set()
        for channel in records(archive, archive.getinfo('channels.json')):
            source, name = channel['id'], channel['name']
            if (not re.fullmatch('C[A-Z0-9]+', source) or channel.get('is_im')
                    or channel.get('is_mpim') or channel.get('is_private')
                    or source in excluded or name in excluded or re.fullmatch('D[A-Z0-9]+', name)):
                counts['non-public channels skipped'] += 1
                continue
            if not name or '/' in name or name in names or source in result:
                raise ImportFailure('Ambiguous channel metadata')
            names.add(name)
            messages = {}
            for member in days.get(name, []):
                for row in records(archive, member):
                    message = render(row, users, source, counts)
                    if not message:
                        continue
                    if message.timestamp in messages:
                        if messages[message.timestamp] != message:
                            raise ImportFailure('Conflicting messages at one timestamp')
                        counts['duplicate records skipped'] += 1
                    messages[message.timestamp] = message
            ordered = []
            roots = set()
            for stamp in sorted(messages):
                message = messages[stamp]
                if message.parent == stamp:
                    roots.add(stamp)
                elif message.parent not in roots:
                    counts['replies without earlier root skipped'] += 1
                    continue
                ordered.append(message)
            result[source] = name, ordered
        if days.keys() - names:
            counts['unlisted folders ignored (including DMs)'] = len(days.keys() - names)
    return result, counts


def discord_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[1-9][0-9]{0,19}', value):
        raise ImportFailure('Invalid Discord snowflake')
    return value


def discord_plan(path):
    """One DiscordChatExporter GuildText JSON. No token, API, or remote media."""
    if path.stat().st_size > 32 * 1024**2:
        raise ImportFailure('Discord JSON exceeds 32 MiB')
    archive = json.loads(path.read_text(encoding='utf-8-sig'))
    channel = archive['channel']
    if channel.get('type') != 'GuildText' or not (archive.get('guild') or {}).get('id'):
        raise ImportFailure('Only Discord server text channels are supported')
    guild = discord_id(archive['guild']['id'])
    source = discord_id(channel['id'])
    counts = Counter()
    messages = {}
    for row in archive['messages']:
        if row.get('type') not in ('Default', 'Reply'):
            counts['unsupported events skipped'] += 1
            continue
        key = discord_id(row['id'])
        parent = key
        if row['type'] == 'Reply':
            ref = row.get('reference') or {}
            if (not ref.get('messageId') or ref.get('channelId', source) != source
                    or ref.get('guildId', guild) not in (None, guild)):
                counts['replies without local parent skipped'] += 1
                continue
            parent = discord_id(ref['messageId'])
            if parent == key:
                raise ImportFailure('Self-referencing Discord reply')
        text = row['content'].strip()
        if row.get('attachments') or row.get('embeds') or row.get('stickers'):
            counts['messages with omitted attachments'] += 1
            text += '\n[attachments omitted]'
        if not text:
            counts['empty messages skipped'] += 1
            continue
        instant = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
        if instant.tzinfo is None:
            raise ImportFailure('Discord timestamps must include a time zone')
        date = instant.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f UTC')
        author = row['author']
        name = ' '.join((author.get('nickname') or author.get('name') or author['id']).split())[:200]
        body = sanitize(f'[Discord | {name} | {date}]\n{text.strip()}', counts)
        nonce = hashlib.sha256(f'discord:{guild}:{source}:{key}'.encode()).hexdigest()
        msg = Message(key, parent, body, nonce)
        if key in messages:
            if msg != messages[key]:
                raise ImportFailure('Conflicting records for one Discord message')
            counts['duplicate records skipped'] += 1
        messages[key] = msg
    # Discord snowflakes sort chronologically. Keep reply chains only when
    # their parent is replayable, including replies to earlier replies.
    accepted = {}
    for key in sorted(messages, key=int):
        msg = messages[key]
        if msg.parent != key and msg.parent not in accepted:
            counts['replies without local parent skipped'] += 1
            continue
        accepted[key] = msg
    return {source: (channel['name'], list(accepted.values()))}, counts


def client(port):
    token = os.environ.pop('KACHD_TOKEN', '')
    if not token:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            token = getpass.getpass('Kachd session token: ')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', token):
        raise ImportFailure('Invalid session token format')

    def request(path, payload=None):
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
        try:
            body = None if payload is None else json.dumps(payload).encode()
            connection.request('GET' if body is None else 'POST', '/api/v1/' + path, body,
                               {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            if response.status != 200:
                raise ImportFailure(f'Kachd returned HTTP {response.status}; stopped')
            envelope = json.loads(response.read(4 * 1024**2))
            if envelope.get('ok') is not True:
                raise ImportFailure('Kachd rejected request')
            return envelope['data']
        finally:
            connection.close()
    return request


def replay(request, community, mapping, channels):
    path = f'communities/{community}'

    def check_private():
        info = request(path)
        if (info['id'] != community or info['visibility'] != 'private'
                or info['joined'] is not True):
            raise ImportFailure('Requires membership in the specified private community')

    check_private()
    allowed = {item['id'] for item in request(path + '/channels')
               if item['communityId'] == community and item['kind'] == 'text'}
    if not allowed.issuperset(mapping.values()):
        raise ImportFailure('Every destination must be a visible text channel in this community')
    for source, destination in mapping.items():
        ids = {}
        for message in channels[source][1]:
            check_private()
            body = {'content': message.content, 'clientNonce': message.nonce}
            if message.timestamp != message.parent:
                body['replyToId'] = ids[message.parent]
            item = request(f'channels/{destination}/messages', body)
            if item['channelId'] != destination or item.get('deletedAt') is not None:
                raise ImportFailure('Unexpected or deleted message returned')
            ids[message.timestamp] = str(UUID(item['id']))
        print(f'{source}: acknowledged {len(ids)} (includes replays)', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--format', choices=('slack', 'discord'), default='slack')
    parser.add_argument('--apply', action='store_true', help='send messages; default is offline')
    parser.add_argument('--port', type=int, help='HTTP port on 127.0.0.1')
    parser.add_argument('--community', type=UUID)
    parser.add_argument('--map', action='append', default=[], metavar='SOURCE_ID=CHANNEL_UUID')
    args = parser.parse_args()
    if not args.archive.is_file():
        parser.error('Provide a local archive file')
    channels, counts = discord_plan(args.archive) if args.format == 'discord' else plan(args.archive)
    mapping = {}
    for pair in args.map:
        source, _, target = pair.partition('=')
        destination = str(UUID(target))
        if source not in channels or source in mapping or destination in mapping.values():
            parser.error('Use known source channel IDs and one-to-one mappings')
        mapping[source] = destination
    for source, (name, messages) in channels.items():
        print(f'{source} {ascii(name)}: {len(messages)} planned -> {mapping.get(source, "unmapped")}')
    for reason, count in counts.items():
        print(f'Warning: {reason}: {count}')
    if not args.apply:
        print('Dry run only; no network requests.')
        return
    if not mapping or not args.community or not args.port or not 1 <= args.port <= 65535:
        parser.error('--apply requires --community, --port (1-65535), and --map')
    print(f'Applying to 127.0.0.1:{args.port}, community {args.community}', flush=True)
    replay(client(args.port), str(args.community), mapping, channels)


if __name__ == '__main__':
    try:
        main()
    except ImportFailure as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(f'Stopped ({type(error).__name__}); check archive, arguments and local server.')
