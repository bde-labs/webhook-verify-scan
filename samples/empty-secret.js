const crypto = require("crypto");

const webhookSecret = process.env.SHOP_WEBHOOK_SECRET || "";
const signingKey = process.env["SHOP_SIGNING_KEY"] ?? "changeme";
const region = process.env.SHOP_REGION || "eu";
let secretValue = '';

function secretFor(name) {
  return crypto.createHash("sha256").update(name).digest("hex");
}
