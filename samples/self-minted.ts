import Stripe from "stripe";

const stripe = new Stripe("sk_test_placeholder");
const endpointSecret = process.env.SHOP_WEBHOOK_SECRET;

export async function handleShopEvent(req: any, res: any): Promise<void> {
  const payload = req.rawBody;
  const header = stripe.webhooks.generateTestHeaderString({
    payload: payload,
    secret: endpointSecret,
  });
  const event = stripe.webhooks.constructEvent(payload, header, endpointSecret);
  res.json({ ok: event.type });
}
