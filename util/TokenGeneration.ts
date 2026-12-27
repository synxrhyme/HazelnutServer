import jwt from "jsonwebtoken";
import { randomUUID } from "crypto";

export function generateUserID() {
    return randomUUID();
}

export function generateAuthToken(userId: string, secretKey: string) {
  return jwt.sign(
    { userId },
    secretKey,
    { expiresIn: "30m" }
  );
}
