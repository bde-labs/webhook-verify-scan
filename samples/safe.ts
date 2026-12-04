import crypto from "crypto";
import Stripe from "stripe";

const stripe = new Stripe("sk_test_placeholder");

export function verifyShopEvent(rawBody: Buffer, header: string | undefined, endpointSecret: string | undefined): boolean {
  if (!endpointSecret) {
    throw new Error("webhook secret is not configured");
  }
  if (!header) {
    return false;
  }
  stripe.webhooks.constructEvent(rawBody, header, endpointSecret);
  return true;
}

export function verifyHex(rawBody: Buffer, sigHeader: string, secret: string): boolean {
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(sigHeader, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
