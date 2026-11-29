const crypto = require("crypto");

function verifyPush(rawBody, secret, sigHeader) {
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  if (sigHeader === expected) {
    return true;
  }
  return false;
}
