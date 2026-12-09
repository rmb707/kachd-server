# Encryption status and acceptance

This document describes boundaries, not a certification. Kachd's native OpenMLS wrapper is explicitly an unaudited integration candidate. Existing release holds remain in force.

## Native Windows browser qualification - November 4

The RMB-4 integrated fixture verifies nine actual Chromium key-setup/storage/recovery checks against production build `kBWIZgUCHaAwTLbqsFraA`, real Next handlers and isolated PostgreSQL. Coverage includes delayed IndexedDB completion reconciliation, reload readiness, same-key recovery, explicit replacement consent, stale-session refusal and fresh-sign-in replacement/auditing, plus mobile viewport reload. The same fixture also exercises encrypted DM/group and keyless-client safety workflows. Evidence: `artifacts/native-prerequisites-20261103/POST-POOL-WEB-ACCEPTANCE.md` and its source-bound verification record. OIDC is synthetic; realtime delivery, offline key-write/reconnect, broader interruption/crash behavior, installed native devices and secure stores remain unqualified. These checks are not an independent audit or a blanket E2EE claim.

## Local key deletion and retry

`wipeAllKeys` acknowledges removal only after IndexedDB confirms deletion. Error, blocked, synchronous failure and missing completion reject; a late event cannot change an already-failed result. Cached connections close and cooperate with version changes. Pending opens and writes started before the wipe are invalidated.

A native IndexedDB delete cannot be cancelled after a blocked event or timeout. The implementation tracks that request separately from the caller promise: reads and new writes stay fenced until every outstanding delete has ended, including overlapping explicit retries. This prevents a queued delete from racing a new key write after the UI has already reported failure.

Sign-out callers retain an accessible error and retry path, and do not navigate after failed cleanup. After successful server-side account deletion, the mounted settings screen retries only local cleanup. That state is not a reload-persistent deletion receipt. These behaviors do not establish physical erasure or cleanup on other devices.

Master qualification on Gaming:24 combined key-storage, wipe, caller, sign-out and crypto checks passed with no skips; full web TypeScript passed in19.14s with684 stable source inputs. All eight selected source/test files matched Mac/Gaming bytes. The two master-added cases exercise blocked/timeout native-request lifetimes and retry overlap. Tests use Web Crypto plus eventful IndexedDB/React doubles, not a real browser or user key database. Multi-tab, crash/reload durability and actual supported-device behavior remain unqualified. Receipts: `master/key-wipe14-integration/` under the November1 private artifact root.

## Current protection boundaries

| Surface | Current design | Limit |
|---|---|---|
| Community channels | Server-readable content, authenticated transport and access controls | Instance administrators can access stored content. |
| Legacy private messages | WebCrypto X25519 and AES-GCM, with encrypted recovery backups | Static shared secrets do not provide MLS forward secrecy or post-compromise security. The server supplies the client code and key directory. Existing legacy plaintext/attachment paths are not an E2EE guarantee. |
| Native MLS candidate | OpenMLS, signed device authority, scoped state, prepare/persist/confirm and authenticated delivery | Integration, migration, device/release qualification and independent audit remain necessary. |
| Community voice | LiveKit transport/media mechanisms; backend-derived room keys | The backend knows the key. Do not claim confidentiality from the server operator. |

The legacy edit path now rejects an encrypted-to-plaintext downgrade, an omitted encryption flag, malformed IVs and reuse of the edited row's previous IV. Persistence and realtime events use the same validated state. This does not prevent all nonce reuse across legacy messages or authenticate a malicious client's ciphertext; it is a local hardening measure, not a new protocol.

Recovery phrase validation checks the checksum as well as membership in the wordlist. Recovery input is normalized before deriving the legacy backup key. Existing backup parameters remain unchanged so history remains recoverable; do not silently increase KDF iterations on unversioned records.

## Private text enforcement qualified November 1

Legacy DM and group text now have a persistent conversation policy. The first successful encrypted send adopts required encryption; retained encrypted history also initializes it. Deleting messages, missing local keys, omitted flags and membership changes cannot clear that requirement. Historical plaintext remains readable. Encrypted history deleted before migration cannot be inferred from the remaining database.

Send/edit mutations enforce current membership and policy under the same database transaction as the message. Group encryption requires the current member key wraps. Clients block sending or editing while policy is unknown or required keys are unavailable. These checks do not establish identity authenticity or expand the media/call guarantees above.

The integrated change passed 60 focused tests and the full web TypeScript check. An isolated PostgreSQL 18.6 fixture additionally exercised the actual production domain helper, Drizzle/postgres.js driver, migration/backfill, direct-writer enforcement, rollback and concurrent policy/membership changes. Master review corrected JSON parameter transport and API error typing. Receipts are under `artifacts/needle-mover-20261101/master/real-pg/`; the fixture is stopped. This qualifies those selected paths, not a complete installation, production migration, PostgreSQL 16 container, real browser or native device.

## Independent native realms — qualified candidate

Source `13be1bc7370b` adds separately confirmed origin/issuer/audience realms. Native state uses realm-bound sealing keys and authenticated KSR1 snapshots; independent enrollment uses a versioned v2 phrase wrap bound to the same realm. Legacy unscoped KSN1 snapshots and hosted v1 enrollment remain distinct and compatible. Copying a snapshot or accidentally reusing a wrapping key across realms does not permit cross-realm opening. The server pins one realm per DS database and refuses existing identities without that binding; it does not silently rebind legacy accounts.

Recovery continuity verifies a phrase-derived AIK against a separately retained/confirmed AIK/head/sequence anchor and the signed authority history. The persisted result explicitly says `deviceAdmitted:false`. It grants no device enrollment, sending authority or MLS history restoration. A server's candidate identity/head is a hint, never an independent anchor. Recovered-device addition, generation changes, long-history pagination and client integration remain separate engineering work.

Master qualification on RMB-Gaming: 66 Rust tests passed, with one existing ignored fixture test; 17 Dart wrapper/store tests, nine realm web tests, full web TypeScript and targeted Dart analysis passed. Actual production secureRows with real Drizzle/postgres.js passed PostgreSQL 18.6 competing-realm pinning, atomic enrollment/constraint rollback, replay, unbound-account refusal and encrypted recovery transport checks. The temporary DB was removed and the central fixture stopped. Receipts: `artifacts/needle-mover-20261101/master/realm-native/`.

These selected paths do not qualify the complete Flutter/device journey, real IdP/TLS, production migration or an independent cryptographic audit. Native discovery remains disabled pending its existing acceptance gates. The ordered-history/realm migration dependencies are registered as source, with no production DDL or feature activation.

## Required evidence before a strong E2EE claim

1. Clients authenticate participant/device identities and refuse substituted, revoked or forked authority. An instance operator must not be able to add a hidden device.
2. Message headers, group membership and attachments are authenticated; tampering, replay and cross-account/group substitution fail without plaintext fallback.
3. MLS membership changes and ratchet state persist before ciphertext or plaintext leaves the transaction engine. Crash, retry, concurrent-writer and rollback tests cover the actual host store.
4. Removal blocks future epochs, and self-update establishes the intended forward-secrecy/post-compromise properties. Verify these on the actual integration, not only the library.
5. Client keys and sessions are isolated by instance, account and device. Server selection must not weaken issuer/audience checks or reuse another instance's credentials.
6. Key recovery, lost devices, history continuity, old app versions and storage failures have tested user journeys.
7. A server-blind private-call design derives media keys on authenticated clients. The current server-derived community key is not that design.
8. Real signed clients, update authenticity and supported platforms pass acceptance. Independent reviewers assess the integrated application with a published scope and resolution of findings.

Encryption, verification and security updates belong in the free core. Paid operation must not grant Kachd access to private-message keys, hide identity warnings or introduce a weaker fallback.

References: [MLS protocol, RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html), [MLS architecture, RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html), [OWASP cryptographic storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).

## Recovered-device admission acceptance — 2026-11-01

The master qualified the versioned AIK-authorized recovered-device candidate on the shared Gaming source:67 native tests passed/1 existing ignored,20 Dart tests and scoped analysis passed,16 focused server tests/full web TypeScript passed. Actual PostgreSQL18.6 execution through production secureRows/getDb/createDbPg/Drizzle/postgres.js passed all9 admission cases: identical/different operation races with observed backend row waits; ordinary ordered publication racing recovery and actual23514 CAS rollback; expired grant; receipt/device/key unique conflicts without partial effects; signed-history key reuse; exact response-loss/fresh-session reconciliation and actual signed revocation refusal.86 production source pins remained unchanged. Exact receipts: `artifacts/needle-mover-20261101/master/recovery-admission-pg/acceptance.json` and `fixture.json`. Owned rows/root pin were removed, disposable database absence verified, central fixture stopped/status3/no PID.

Master corrected harness-only profile location, polymorphic SQL parameter typing and reserved-connection option metadata before accepting the final run. Failed receipts remain on Gaming. Those fixes did not change production SQL, cryptography, parameters or results; the final adapter preserves the pool's actual production serializers.

Signing-input reservations (`secure-ordered-preparation.sql`) and recovery grant/receipt migration are registered as source-only foundation steps. No production migration, endpoint activation or store rollout occurred. Continuity-only recovery remains distinct from device admission. Admission does not restore old MLS message history, recover a lost independent trust anchor, or constitute a blanket encryption audit/E2EE claim. Combined Flutter/device/HTTP and clean-install acceptance remain open; existing flags/holds stay intact.


## Browser key-storage acceptance — 2026-11-01

Key storage now bounds IndexedDB opens and read completion, rejects blocked or failed opens, closes obsolete connections, and allows an individual cancelled writer to leave a shared reader healthy. The existing atomic key-pair commit and pending-deletion fences remain in force. Validation: 36 focused checks and full web TypeScript passed.

A fresh Chromium 148 profile exercised actual IndexedDB and WebCrypto: all six groups passed, covering committed pairs across reload, blocked deletion and read/write fences, late deletion plus explicit retry, version-change closure, cancellation during a queued open without persisted keys, and final database absence. No native events were simulated. Evidence: `artifacts/needle-mover-20261101/master/idb-browser-v1/{result,controller-result}.json`; the browser, server, profile and all observed task processes were confirmed absent. This qualifies the tested browser flows; crash/power-loss durability, other browser/platform behavior and physical erasure remain unqualified.


## Abrupt browser termination and reopen — 2026-11-01

Four additional real Chromium cases passed on Gaming using the unchanged storage source from `88e82308`: a committed pair survived abrupt termination; an aborted write preserved the previous complete pair; termination during a genuine active IndexedDB transaction exposed no partial replacement; and an acknowledged wipe remained absent after termination and reopen. The active transaction callback was instrumented and bounded; this is a specific transaction boundary, not arbitrary disk-write timing. Each phase used `Windows.TerminateProcess` on verified members of the fixture's Windows Job, confirmed exits through held process handles, and reopened the same disposable profile and origin. No graceful browser close substituted for a crash.

Evidence: `artifacts/needle-mover-20261101/master/idb-browser-v3/{crash-result,controller-result}.json`. All four termination receipts passed, including the active-transaction deadline. The existing six browser cases also passed. Total run: 3.2 seconds; the owned job was empty, held processes exited, observed PIDs were absent and the disposable profile was removed. A prior attempt stopped on the controller's exit-confirmation guard; its failed receipt is retained. Master corrected termination ordering to dispatch to the complete validated Chromium snapshot before waiting, without extending the overall boundary.

This qualifies these Windows/Chromium process-crash flows. Power loss, filesystem failure, other browser/platform behavior and physical erasure remain unqualified. No cryptographic algorithm, encryption claim, default capability or production setting changed.
