const { req } = require("./helpers/setup");
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

const { aesGcmEncrypt, aesGcmDecrypt, deriveAesKey } = req("util/CryptUtils.js");

describe("CryptUtils.aesGcmEncrypt / aesGcmDecrypt", () => {
    const key = crypto.randomBytes(32);

    it("Roundtrip liefert den Klartext zurück (inkl. Unicode)", async () => {
        const text = JSON.stringify({ header: "x", body: { text: "Grüße 👋" } });
        const enc = await aesGcmEncrypt(key, text);
        assert.equal(await aesGcmDecrypt(key, enc.iv, enc.data, enc.tag), text);
    });

    it("Wire-Format: base64 iv (12 Byte), data, tag (16 Byte) getrennt", async () => {
        const enc = await aesGcmEncrypt(key, "hallo");
        assert.deepEqual(Object.keys(enc).sort(), ["data", "iv", "tag"]);
        assert.equal(Buffer.from(enc.iv, "base64").length, 12);
        assert.equal(Buffer.from(enc.tag, "base64").length, 16);
        assert.equal(Buffer.from(enc.data, "base64").length, 5);
    });

    it("jede Verschlüsselung nutzt eine neue IV", async () => {
        const a = await aesGcmEncrypt(key, "x");
        const b = await aesGcmEncrypt(key, "x");
        assert.notEqual(a.iv, b.iv);
    });

    it("manipulierter Tag wird abgelehnt", async () => {
        const enc = await aesGcmEncrypt(key, "hallo");
        const tag = Buffer.from(enc.tag, "base64");
        tag[0] ^= 0xff;
        await assert.rejects(aesGcmDecrypt(key, enc.iv, enc.data, tag.toString("base64")));
    });

    it("manipulierte Daten werden abgelehnt", async () => {
        const enc = await aesGcmEncrypt(key, "hallo");
        const data = Buffer.from(enc.data, "base64");
        data[0] ^= 0x01;
        await assert.rejects(aesGcmDecrypt(key, enc.iv, data.toString("base64"), enc.tag));
    });

    it("falscher Schlüssel wird abgelehnt", async () => {
        const enc = await aesGcmEncrypt(key, "hallo");
        await assert.rejects(aesGcmDecrypt(crypto.randomBytes(32), enc.iv, enc.data, enc.tag));
    });

    it("ohne Schlüssel (Handshake nicht fertig) wird abgelehnt", async () => {
        const enc = await aesGcmEncrypt(key, "hallo");
        await assert.rejects(aesGcmDecrypt(undefined, enc.iv, enc.data, enc.tag));
    });
});

describe("CryptUtils.deriveAesKey", () => {
    it("entspricht HKDF-SHA256(salt = 32 Nullbytes, info = 'mlkem768-hkdf-aes256gcm-v1', 32 Byte)", async () => {
        const secret = crypto.randomBytes(32);
        const expected = Buffer.from(crypto.hkdfSync("sha256", secret, Buffer.alloc(32), Buffer.from("mlkem768-hkdf-aes256gcm-v1"), 32));
        const key = await deriveAesKey(secret);
        assert.ok(Buffer.isBuffer(key));
        assert.equal(key.length, 32);
        assert.deepEqual(key, expected);
    });

    it("ist deterministisch und hängt vom Secret ab", async () => {
        const s = crypto.randomBytes(32);
        assert.deepEqual(await deriveAesKey(s), await deriveAesKey(s));
        assert.notDeepEqual(await deriveAesKey(s), await deriveAesKey(crypto.randomBytes(32)));
    });

    it("eigener salt/info verändert das Ergebnis", async () => {
        const s = crypto.randomBytes(32);
        assert.notDeepEqual(await deriveAesKey(s), await deriveAesKey(s, Buffer.alloc(32, 1)));
        assert.notDeepEqual(await deriveAesKey(s), await deriveAesKey(s, null, Buffer.from("other")));
    });
});
