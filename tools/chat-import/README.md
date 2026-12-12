# Slack and Discord channel replay for local Kachd

Python 3.9+, standard library only. From the repository root, preview a **trusted**
Slack export you have permission to share. Dry runs are offline and print channel
names, IDs, planned counts and aggregate warnings, not message text.

```sh
python3 tools/chat-import/chat_import.py ./export.zip
python3 tools/chat-import/chat_import.py ./export.zip --port 8080 \
  --community 11111111-1111-4111-8111-111111111111 \
  --map C012ABC=22222222-2222-4222-8222-222222222222 --apply
```

Replace the example IDs and port. Repeat `--map SLACK_ID=CHANNEL_UUID` for
distinct existing text channels. Omit `--apply` to review mappings first.
Use a dedicated test account with send permission and a short-lived session.
Enter its bearer token at the hidden prompt or inject `KACHD_TOKEN` via the
environment. No credential file, command-line token, proxy or redirects.
Only use a trusted Kachd HTTP listener on `127.0.0.1`, never a tunnel.

**Apply sends real messages** visible to destination readers, with normal
moderation, realtime events and possible notifications. Review membership and
integrations first. Only joined communities with visibility exactly `private`
qualify. All mappings are checked before writing; privacy is checked again
before each POST, not atomically with it. Keep settings fixed during import.

## Scope and recovery

- Reads root `channels.json`, optional `users.json`, and exact
  `channel-name/YYYY-MM-DD.json` entries in memory without extracting. Only
  public Slack C-ID channels; no DMs, group DMs or private groups. Relies on
  accurate export metadata. JSON limits: 32 MiB per read member, 256 MiB
  total. Memory use can exceed ZIP sizes substantially.
- Replays plain text as the authenticated account with original name (up to
  200 characters, fallback ID) and UTC time in the body, not backdated.
  Replaces ASCII `@` and Slack special mention openers; this affects email
  addresses too. Links may remain in text. No attachment downloads/uploads,
  rich blocks, reactions, edit history or deletion sync. Unsupported events
  and empty messages skipped; long bodies truncated to 4000 characters.
- Replies reference an earlier imported root via `replyToId`, not a separate
  Kachd thread. Missing-root replies are skipped. Ordering is per channel.
- Stops on errors, including slowmode or rate limits. No rollback. After
  resolving the issue, rerun with the **same account and mapping**. Kachd
  returns existing messages by channel, author and `clientNonce` (64 hex
  characters from SHA-256 of Slack channel ID and normalized timestamp).
  Existing messages are not updated. Changing accounts or targets can create
  duplicates; do not mix workspaces with overlapping source IDs in one target.

Offline tests: `python3 -B -m unittest discover -s tools/chat-import`.

## Discord server channels

For an **existing local DiscordChatExporter JSON** file (one `GuildText` channel,
up to 32 MiB), use `--format discord`. This is not a Discord account data package
reader. No Discord connection, credentials or download tools are used. Export
metadata does not establish who may read a channel: verify the destination audience
and permission to replay the content before applying. DMs, group DMs, private
threads and non-text channel types are rejected.

```sh
python3 tools/chat-import/chat_import.py --format discord channel.json
python3 tools/chat-import/chat_import.py --format discord channel.json --port 8080 \
  --community 11111111-1111-4111-8111-111111111111 \
  --map 123456789012345678=22222222-2222-4222-8222-222222222222 --apply
```

Only `Default` and `Reply` rows are replayed, ordered by numeric source message ID.
References outside this channel, missing parents and unsupported events are skipped.
Attachments, embeds and stickers are not fetched. Attribution, text length, mention
neutralization, private destination and retry limitations above apply. Discord
nonces use guild, channel and message IDs. Neither format imports identities,
permissions, memberships or original server timestamps; verify those separately.
