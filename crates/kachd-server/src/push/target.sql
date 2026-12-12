SELECT n.user_id, n.channel_id, d.platform, d.environment, d.token
FROM push_outbox p
JOIN notifications n ON n.id=p.notification_id
JOIN push_devices d ON d.id=p.device_id AND d.session_id=p.session_id AND d.user_id=n.user_id
JOIN user_sessions s ON s.id=p.session_id AND s.user_id=n.user_id
JOIN users u ON u.id=n.user_id
LEFT JOIN account_settings a ON a.user_id=n.user_id
WHERE p.notification_id=$1 AND p.device_id=$2 AND p.attempts=$3 AND p.expires_at>now()
  AND s.revoked_at IS NULL AND s.expires_at>now() AND u.disabled_at IS NULL AND n.read_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE
      (b.blocker_id=n.actor_id AND b.blocked_id=n.user_id) OR (b.blocker_id=n.user_id AND b.blocked_id=n.actor_id))
  AND (n.conversation_id IS NULL OR EXISTS (SELECT 1 FROM dm_participants m
      WHERE m.conversation_id=n.conversation_id AND m.user_id=n.user_id AND m.left_at IS NULL))
  -- A user can read the conversation without visiting the notification inbox.
  -- Check the specific message, not the whole room: newer messages still alert.
  AND (n.kind <> 'dm' OR n.message_id IS NULL OR EXISTS (
      SELECT 1 FROM dm_messages m
      LEFT JOIN dm_reads r ON r.conversation_id=m.conversation_id AND r.user_id=n.user_id
      WHERE m.id=n.message_id AND m.conversation_id=n.conversation_id
        AND m.deleted_at IS NULL AND m.seq > COALESCE(r.last_read_seq, 0)))
  AND (n.kind NOT IN ('mention','reply') OR n.message_id IS NULL OR EXISTS (
      SELECT 1 FROM messages m
      LEFT JOIN channel_reads r ON r.channel_id=m.channel_id AND r.user_id=n.user_id
      WHERE m.id=n.message_id AND m.channel_id=n.channel_id AND m.deleted_at IS NULL
        AND (r.last_read_at IS NULL OR m.created_at > r.last_read_at)))
  -- A redial must not revive the previous call's notification. At most one
  -- ringing/active call exists per conversation. Expiry is otherwise lazy.
  AND (n.kind <> 'call' OR EXISTS (
      SELECT 1 FROM dm_calls c WHERE c.conversation_id=n.conversation_id
        AND c.initiated_by=n.actor_id AND c.status='ringing' AND c.started_at <= n.created_at
        AND c.started_at > now()-make_interval(secs => $4)))
  AND COALESCE(CASE n.kind WHEN 'dm' THEN a.notify_dms WHEN 'mention' THEN a.notify_mentions
      WHEN 'reply' THEN a.notify_replies WHEN 'call' THEN a.notify_calls WHEN 'invite' THEN a.notify_invites
      WHEN 'friend_request' THEN a.notify_friend_requests END, true)
  AND NOT (COALESCE(a.quiet_hours_enabled, false) AND EXISTS (
      SELECT 1 FROM (VALUES (n.created_at), (now())) AS t(instant)
      CROSS JOIN LATERAL (SELECT (t.instant AT TIME ZONE d.time_zone)::time AS local_time,
          COALESCE(a.quiet_hours_start,'22:00')::time AS start_at, COALESCE(a.quiet_hours_end,'07:00')::time AS end_at) q
      WHERE CASE WHEN start_at < end_at THEN local_time >= start_at AND local_time < end_at
          ELSE local_time >= start_at OR local_time < end_at END))
