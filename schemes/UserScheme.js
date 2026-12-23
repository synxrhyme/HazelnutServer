const mongoose = require("mongoose");

const UserScheme = new mongoose.Schema({
    userId:           String,
    username:         String,
    fcmToken:         String, // null = keine Einwilligung in Push
    pushKey:          String, // AES-256-Schlüssel (b64) des Geräts für Push-Inhalte, null = alte App
    deviceKeyHash:    String, // SHA-256 des Geräteschlüssels, siehe verifyDeviceKey
    createdTimestamp: String,

    online:           { type: Boolean, default: false },
    lastSeen:         { type: String,  default: () => new Date().toISOString() },
});

module.exports = { UserScheme };