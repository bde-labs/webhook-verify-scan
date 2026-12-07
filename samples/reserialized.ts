import Stripe from "stripe";

const stripe = new Stripe("sk_test_placeholder");

export function onPaid(req: any, endpointSecret: string): string {
  const header = req.headers["stripe-signature"];
  const event = stripe.webhooks.constructEvent(JSON.stringify(req.body), header, endpointSecret);
  return event.id;
}
