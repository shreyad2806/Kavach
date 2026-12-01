import { timingSafeEqual } from "node:crypto";

export function apiKeyAuth(req, res, next) {
  const expected = process.env.API_KEY;
  if (!expected) {
    return res.status(503).json({
      error: "Backend authentication is not configured",
    });
  }

  const supplied = req.get("x-api-key") || "";
  const suppliedBuffer = Buffer.from(supplied, "utf8");
  const expectedBuffer = Buffer.from(expected, "utf8");
  const valid =
    suppliedBuffer.length === expectedBuffer.length &&
    timingSafeEqual(suppliedBuffer, expectedBuffer);

  if (!valid) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return next();
}
