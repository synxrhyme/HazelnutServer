const { req, JWT_SECRET } = require("./helpers/setup");
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");

const { generateUserID, generateAuthToken } = req("util/TokenGeneration.js");

describe("TokenGeneration.generateUserID", () => {
    it("ist eindeutig und enthält nichts vom FCM-Token", () => {
        const ids = new Set(Array.from({ length: 2000 }, () => generateUserID("abcdefghijKLMNOpqrstuvwxyz")));
        assert.equal(ids.size, 2000);
        assert.ok([...ids].every((id) => !id.includes("KLMNO")));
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
