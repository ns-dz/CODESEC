import crypto from "node:crypto";
export function digest(input) {
  return crypto.createHash("sha1").update(input).digest("hex");
}
