# Shipping price and demo mode

The brand fetches a Delhivery shipping estimate, sees its wallet deduction, and confirms payment. The amount comes from Delhivery's tax-inclusive `total_amount`, using Surface prepaid delivery and the greater of actual or volumetric weight. There is no invented fallback price.

Required: `DELHIVERY_API_TOKEN`, confirmed creator delivery address, brand pickup pincode, package weight in kg and dimensions in cm. The token stays on the backend. Only the price and wallet information are returned to the brand; the creator's address remains private.

`SHIPPING_TEST_MODE=false` is the default. Missing live credentials block quotes and bookings; they never generate fake tracking. Simulation requires explicitly setting `SHIPPING_TEST_MODE=true`. In simulation, price lookups still use the real configured key. Confirmation deducts the quote from the demo brand workspace wallet and records a shipping fee, but courier booking is simulated and tracking begins with `TEST`.

When ready for real deliveries, explicitly set `SHIPPING_TEST_MODE=false` and restart/redeploy the backend. Use a production Delhivery key and API host (`https://track.delhivery.com`, the default). New confirmed shipments then book real Surface deliveries. Existing demo shipments are not converted into real bookings.

Quotes expire after 15 minutes and are tied to the campaign, creator, package, addresses and shipping mode. Changed details or mode require a fresh quote. Balance and the payment receipt change atomically; repeated confirmations cannot debit the same shipment twice. Wallet entries display as Shipping Fee.

A courier booking failure leaves the paid shipment request available for an operator to retry without another wallet debit. Refunds/cancellations and reconciliation against later weight adjustments are separate operational work; no additional automatic adjustments are implemented here.

References: [Delhivery charge calculation](https://delhivery-express-api-doc.readme.io/reference/invoice-shipping-charge-api), [volumetric weight](https://help.delhivery.com/docs/calculating-volumetric-weight). Delhivery describes these prices as estimates; final invoiced charges can differ.

## Live operation

Set `SHIPPING_TEST_MODE=false`, `DELHIVERY_API_TOKEN` to the production token and `DELHIVERY_BASE_URL=https://track.delhivery.com` in the running backend environment, then restart/redeploy. An existing explicit `SHIPPING_TEST_MODE=true` must be changed; a code update does not override environment settings.

After brand payment and creator address confirmation, UGCad registers the pickup warehouse, manifests the prepaid Surface shipment, stores the real AWB and tracking link, fetches the label and requests pickup for the next working day at 10:00 IST (Sunday skipped). Pickup dates are requests subject to courier availability. Statuses are refreshed from Delhivery when shipment details are opened.

A failed pickup request preserves the AWB and wallet payment. The existing generate-label action retries pickup without buying another label. If pickup confirmation times out, support must reconcile it with Delhivery before retrying. `pickup_request_id`, `pickup_date`, `pickup_error` and `pickup_booking_unknown` record the result. No request ID means pickup is not confirmed.

Demo AWBs and demo wallet payments are never silently turned into live bookings. Reconcile the demo charge and shipment with support before making a fresh real order. No automatic deletion, conversion or wallet reset is performed by switching mode.

Verify configuration with read-only Delhivery serviceability/rate requests. Do not manifest a parcel to test production credentials. Test bookings use mocked HTTP clients.

Pickup API: https://delhivery-express-api-doc.readme.io/reference/pickup-request-creation-api
