const jwt    = require("jsonwebtoken");
const { randomUUID } = require("crypto");

function generateUserID() {
    return randomUUID();
}

function generateAuthToken(userId, secretKey) {
  return jwt.sign(
    { userId },
    secretKey,
    { expiresIn: "30m" }
  );
}

module.exports = { generateUserID, generateAuthToken };