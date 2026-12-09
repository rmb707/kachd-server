# Optional services and monetization

This is the proposed operating boundary, not a price list or an assertion that the distributed service already exists.

## Independent platform

The intended free core includes community communication, files, moderation, encryption, protocol documentation and official client compatibility. Operators configure their own infrastructure and identity. Self-hosted software is free of a Kachd license charge; servers, bandwidth and third-party providers can still cost money.

Local limits should be under the instance operator's control. Hosted resource allowances must not be confused with software capability limits. Core operation should remain usable if Kachd's optional services are unavailable or the operator stops paying for them.

## Paid operation

Kachd can sell hosting, upgrades, backup restoration, support and clearly bounded storage/voice capacity. Independent hosts can optionally buy official-app push, managed voice connectivity and commerce operation. State which services receive content or metadata, what remains on the instance and whether a hosted deployment uses shared or dedicated infrastructure.

Meter our services on the infrastructure we operate, with per-instance credentials and limits. Editable self-hosted counters cannot authorize charges or prove our service usage. Protect against cross-instance requests and define suspension, cancellation and data export without deleting the operator's local history.

## Payments

Two flows remain distinct: customers paying Kachd for our services, and merchants using a Kachd-operated Stripe Connect integration to receive customer payments.

The managed commerce design must bind each instance to authorized merchants, keep platform secrets on our service, verify Stripe events and deliver signed/replay-safe entitlement events to the right instance. Handle retries, outages, refunds, disputes and disconnection. Fees must be disclosed before transactions. Kachd must not assume revenue from payments processed independently outside its service.

The existing in-application Connect implementation is a starting point. It is not yet a qualified multi-instance commerce gateway. Mobile digital purchases also require platform- and region-specific store billing review; Stripe connectivity does not create an exemption.

## Licensing and brand

The software license and paid service terms are separate. A genuine open-source license permits commercial use; hosting competitors cannot be prohibited merely because they compete with Kachd. Trademark policy can distinguish official clients/hosting from third-party deployments without misrepresenting the software's rights. See [licensing](LICENSING.md).
