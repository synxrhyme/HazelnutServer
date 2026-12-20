const { req, JWT_SECRET } = require("./helpers/setup");
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");

const { generateUserID, generateAuthToken, generateRefreshToken } = req("util/TokenGeneration.js");

describe("TokenGeneration.generateUserID", () => {
    const fcm = "abcdefghijKLMNOpqrstuvwxyz";

    it("besteht aus <0-98><fcmToken[10..15)><0-998>", () => {
        for (let i = 0; i < 50; i++) {
            const id = generateUserID(fcm);
            assert.match(id, /^\d{1,2}KLMNO\d{1,3}$/);
        }
    });

    it("akzeptiert nicht-String-Tokens (toString)", () => {
        assert.match(generateUserID(12345678901234567890n), /^\d+$/);
    });

    it("ist eindeutig genug für parallele Signups", { todo: "nur ~99*999 Varianten pro FCM-Präfix, keine Kollisionsprüfung beim Signup" }, () => {
        const ids = new Set(Array.from({ length: 2000 }, () => generateUserID(fcm)));
        assert.equal(ids.size, 2000);
    });
});

describe("TokenGeneration.generateAuthToken", () => {
    it("signiert { userId } mit dem Secret", () => {
        const payload = jwt.verify(generateAuthToken("u1", JWT_SECRET), JWT_SECRET);
        assert.equal(payload.userId, "u1");
    });

    it("läuft nach genau 30 Minuten ab", () => {
        const payload = jwt.decode(generateAuthToken("u1", JWT_SECRET));
        assert.equal(payload.exp - payload.iat, 30 * 60);
    });

    it("ist mit anderem Secret ungültig", () => {
        assert.throws(() => jwt.verify(generateAuthToken("u1", JWT_SECRET), "other"), { name: "JsonWebTokenError" });
    });
});

describe("TokenGeneration.generateRefreshToken", () => {
    it("liefert 64 Zufallsbytes als Hex (128 Zeichen), jedes Mal neu", () => {
        const a = generateRefreshToken();
        assert.match(a, /^[0-9a-f]{128}$/);
        assert.notEqual(a, generateRefreshToken());
    });
});
