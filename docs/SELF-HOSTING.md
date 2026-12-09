# Development and self-hosting status

Kachd is being separated from its hosted environment. This is a developer preparation guide, not a production installation claim.

The first executable [runtime stage](RUNTIME.md) exports the app/auth schemas and supplies an isolated, persistent PostgreSQL container with transaction and restart smoke checks. It needs no provider credentials and starts no web service. The same guide includes a separate independent-instance discovery smoke command; passing metadata checks never qualifies native login.

The next [browser/database stage](BROWSER-STAGE.md) supplies a source-selected Node build, operator secret mounts, a least-privilege app role, version preflight and loopback HTTP smoke. It awaits Docker acceptance; production startup refuses pending portable backend services.

## Existing portability

- PostgreSQL: the web backend supports `DB_DRIVER=pg` and a normal `DATABASE_URL`, as well as hosted drivers.
- Object storage: the S3 adapter accepts `R2_ENDPOINT`, `R2_REGION`, bucket and scoped credentials.
- Realtime: the Pusher-compatible adapter accepts a configured host; the test stack uses Sockudo.
- Calls: LiveKit can be independently operated, but requires proper public networking, certificates and TURN configuration.

A bounded RMB-4 qualification now proves actual bidirectional generated audio
through native LiveKit 1.13.11 and two Chromium peers, including decoded waveform
checks and anonymous administration refusal. Its signaling/UDP listeners are
loopback-only, with TCP fallback disabled. This is service-level evidence, not
full acceptance of Kachd calls, native devices, public TLS or TURN. A separate
configured-profile candidate now passes 101 selected tests and a strict
854-input build. Normal OIDC browser sign-in verifies token refusal boundaries,
scoped owner authorization and an actual application join to the local SFU.
The candidate fixes CSP for the configured operator voice origin and wraps
mobile controls so microphone/disconnect buttons stay in view. Its bounded
runtime now verifies an ACTIVE SFU participant, fake-microphone audio publication
and removal through the actual Disconnect control, without wrapping the native
browser RTC constructor. The synthetic STUN destination is separate from the
RTC UDP mux; this is not public STUN/NAT qualification. A further bounded run
verifies decoded generated 440/660 Hz audio in both directions between two normally
signed-in accounts in separately launched Chromium browsers. Both real Disconnect
controls work. The bounded fixture uses in-process GPU execution and observes its
idle SQL observer disconnect before starting the second browser, preserving the
24-process/3-GiB runtime cap and real app pools. This is not default browser-process
topology, physical microphone/speaker, native-client or public-network acceptance.
The earlier unconfigured-service refusal profile remains separate evidence.

The existing `apps/web/e2e/stack/docker-compose.yml` is a disposable test stack with synthetic credentials. Do not expose it publicly or treat its defaults as a production installer.

## Work required for an independent install

1. Qualify instance-owned authentication. The browser backend has explicit `KACHD_AUTH_MODE=independent` OIDC mode. Hosted NorfBay remains the default. [Private native handoff](NATIVE-INSTANCE-CONTRACT.md) and [independent encrypted realms](ENCRYPTION.md) are implemented candidates with separate acceptance gates; native discovery remains disabled.
2. Validated instance configuration for public URL, database, object storage, realtime, email, scanning and optional services. Generate secrets locally; never ship Kachd production values. Server-readable moderation and encrypted-private reporting need distinct handling.
3. Complete and qualify durable work, migrations, upgrades and recovery. [Upload jobs](PORTABLE-JOBS.md), [shared limits](PORTABLE-LIMITS.md) and [database/object recovery](RECOVERY.md) now have scoped implementation and acceptance evidence. Other consequential jobs, complete recovery consistency and container operation remain open.
4. Qualify official-client enrollment for a private HTTPS server, including per-instance session/key isolation, callbacks and recovery. Endpoint/discovery validation does not authorize native login or make an arbitrary server trusted; the [native contract](NATIVE-INSTANCE-CONTRACT.md) remains default-off until its client/device gates pass.
5. Official-app push through a scoped relay, or a separately signed app with the operator's own provider configuration. Never share the official app's APNs/FCM credentials with instance operators.
6. Clean installation, upgrade, recovery and supported-device acceptance using the packaged release. A browser install and a native release require different evidence.

Start with independent instances as separate networks. A server selector does not implement federation or make accounts/friends portable between them.

Keep backups and secrets outside exported source. Record the exact supported configuration and verify restoration before offering managed operation. Do not launch a public installation with fake credentials, disabled verification, a plaintext fallback or an audit claim based on unit tests.

## Independent browser authentication

Configure these server-side values through the operator's secret/configuration mechanism:

```text
KACHD_AUTH_MODE=independent
KACHD_INSTANCE_URL=https://community.example
NEXT_PUBLIC_APP_URL=https://community.example
NEXT_PUBLIC_APP_ORIGIN=https://community.example
KACHD_OIDC_ISSUER=https://identity.example/realms/community
KACHD_OIDC_AUTHORIZATION_URL=https://identity.example/realms/community/protocol/openid-connect/auth
KACHD_OIDC_TOKEN_URL=https://identity.example/realms/community/protocol/openid-connect/token
KACHD_OIDC_USERINFO_URL=https://identity.example/realms/community/protocol/openid-connect/userinfo
KACHD_OIDC_CLIENT_ID=<registered instance client ID>
KACHD_OIDC_CLIENT_SECRET=<runtime secret, not a source file>
```

Register the exact callback `https://community.example/api/auth/oauth2/callback/instance`. The provider must support authorization-code PKCE, the RFC9207 issuer response parameter and authenticated UserInfo with an immutable `sub` and boolean `email_verified=true`. The configured issuer/endpoints share an origin. HTTPS is required; plain HTTP is accepted only for non-production loopback tests. No request can choose these endpoints.

Use a fresh instance database. This mode does not migrate hosted NorfBay accounts or attach identities by matching email. Account linking stays disabled, and existing accounts with a colliding email are refused. Configure the owner email and signup/invitation policy deliberately; existing signup restrictions still apply. The official native broker and trusted hosted consumer applications remain unavailable in independent mode.

For hosted operation, trusted consumer applications now require their explicit runtime credential; no embedded fallback is used. Review the live consumer credential and rotation separately before publication. No live credential or deployment was changed by this engineering work.
