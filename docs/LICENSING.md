# Kachd Open-Source Licensing

Approved by the owner on December 7, 2026.

Kachd uses a dual-component license split designed to maximize community adoption and trust while protecting against uncompensated proprietary SaaS forks:

- **Server & Self-Host Stack (`rust/crates/kachd-server`, `self-host/`): `AGPL-3.0-only`** ([`LICENSE-AGPL-3.0`](../../LICENSE-AGPL-3.0)). Anyone running a modified version over a network must offer corresponding source code under AGPL-3.0-only.
- **Official Clients, Protocol, FFI & Native Core (`rust/crates/kachd-protocol`, `kachd-client`, `kachd-ffi`, `kachd-desktop`, `packages/secure-core/*`, `packages/kachd_native/native`, `apps/apple`, `apps/android`): Apache 2.0 + NO CLAUDE License, `LicenseRef-ANC-1.0`** ([`kachd/LICENSE`](https://github.com/rmb707/kachd/blob/main/LICENSE), [`NOTICE`](https://github.com/rmb707/kachd/blob/main/NOTICE)). Apache 2.0 terms, including its explicit patent grant, with Section 10 withholding every right from Anthropic, PBC and its affiliates, products and crawlers (including training, evaluation and reverse engineering) and full compatibility with Apple App Store and Google Play Store distribution terms.
- **Commercial Licensing:** Organizations that require proprietary server modifications without AGPL-3.0 source disclosure, or commercial enterprise support / white-label rights, may license `kachd-server` commercially from NorfBay LLC (`sales@norfbay.com`).
- **Optional Hosted Services:** Managed hosting, voice infrastructure, push relays, and commerce operations run under separate service terms. Core encryption, self-hosting, and data portability never depend on a paid plan.
- **Trademarks & Excluded Material:** The Kachd and NorfBay marks remain property of NorfBay LLC. Restricted abuse-detection datasets, production configuration, and signing credentials are never part of public source exports.

References: [AGPL-3.0](https://opensource.org/license/agpl-3.0), [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) (base of ANC-1.0), [Open Source Definition](https://opensource.org/osd).
