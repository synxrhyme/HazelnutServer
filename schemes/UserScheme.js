const mongoose = require("mongoose");

const UserScheme = new mongoose.Schema({
    userId:           String,
    username:         String,
    fcmToken:         String,
    deviceKeyHash:    String, // SHA-256 des Geräteschlüssels, siehe verifyDeviceKey
    refreshToken:     String, // nur alte Konten, bis die App ihren Geräteschlüssel hinterlegt hat
    createdTimestamp: String,

    online:           { type: Boolean, default: false },
    lastSeen:         { type: String,  default: () => new Date().toISOString() },
});

module.exports = { UserScheme };