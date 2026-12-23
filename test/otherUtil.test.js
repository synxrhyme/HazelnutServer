const { req, JWT_SECRET, pushes, logs, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");

const { auth, isEmptyObject, sendPushNotification, broadcast } = req("util/OtherUtil.js");
const { aesGcmDecrypt } = req("util/CryptUtils.js");
const { StatusCodes } = req("schemes/StatusCodes.js");
const { generateAuthToken } = req("util/TokenGeneration.js");
const { createModels } = require("./helpers/fakeModel");
const { FakeClient, fakeWss, until } = require("./helpers/fakes");

beforeEach(resetCaptures);

describe("OtherUtil.auth", () => {
    async function setup() {
        const { User } = createModels();
        await User.create({ userId: "u1", username: "alice" });
        return User;
    }

    it("gültiger Token → SUCCESS (0)", async () => {
        const User = await setup();
        assert.equal(await auth(User, "u1", generateAuthToken("u1", JWT_SECRET)), StatusCodes.SUCCESS);
    });

    it("unbekannter User → AUTH_USER_NOT_FOUND (1)", async () => {
        const User = await setup();
        assert.equal(await auth(User, "nobody", generateAuthToken("nobody", JWT_SECRET)), StatusCodes.AUTH_USER_NOT_FOUND);
    });

    it("Token eines anderen Users → AUTH_TOKEN_INVALID (2)", async () => {
        const User = await setup();
        assert.equal(await auth(User, "u1", generateAuthToken("u2", JWT_SECRET)), StatusCodes.AUTH_TOKEN_INVALID);
    });

    it("abgelaufener Token → AUTH_TOKEN_EXPIRED (3)", async () => {
        const User = await setup();
        const expired = jwt.sign({ userId: "u1", exp: Math.floor(Date.now() / 1000) - 10 }, JWT_SECRET);
        assert.equal(await auth(User, "u1", expired), StatusCodes.AUTH_TOKEN_EXPIRED);
    });

    it("fremd signierter Token → AUTH_TOKEN_INVALID (2)", async () => {
        const User = await setup();
        assert.equal(await auth(User, "u1", jwt.sign({ userId: "u1" }, "falsches-secret")), StatusCodes.AUTH_TOKEN_INVALID);
    });

    it("kaputter / fehlender Token → AUTH_TOKEN_INVALID (2)", async () => {
        const User = await setup();
        assert.equal(await auth(User, "u1", "kein.jwt"), StatusCodes.AUTH_TOKEN_INVALID);
        assert.equal(await auth(User, "u1", undefined), StatusCodes.AUTH_TOKEN_INVALID);
    });

    it("DB-Fehler → UNKNOWN_ERROR (4)", async () => {
        const User = { findOne: async () => { throw new Error("db down"); } };
        assert.equal(await auth(User, "u1", "x"), StatusCodes.UNKNOWN_ERROR);
    });

    it("liefert immer einen definierten Code", async () => {
        const User = await setup();
        const codes = new Set(Object.values(StatusCodes));
        for (const token of [undefined, null, "", "x", generateAuthToken("u1", JWT_SECRET)]) {
            assert.ok(codes.has(await auth(User, "u1", token)), `Token ${token}`);
        }
    });
});

describe("OtherUtil.isEmptyObject", () => {
    it("erkennt leere und nicht-leere Objekte", () => {
        assert.equal(isEmptyObject({}), true);
        assert.equal(isEmptyObject({ a: 1 }), false);
        assert.equal(isEmptyObject(Object.create({ inherited: 1 })), true);
    });
});

describe("OtherUtil.sendPushNotification", () => {
    const chat = { chatName: "Team", chatId: 7 };
    const message = { messageId: "m1", chatId: 7, senderId: "u-a", senderName: "alice", text: "Hallo 🌰", sentTimestamp: "2026-11-30T10:00:00.000Z" };
    const key = Buffer.alloc(32, 7);
    const user = { fcmToken: "fcm-1", pushKey: key.toString("base64") };
    const content = async () => {
        const { iv, data, tag } = pushes.sent[0].data;
        return JSON.parse(await aesGcmDecrypt(key, iv, data, tag));
    };

    it("verschlüsselt Text, Absender und Chat und sendet Data-only mit hoher Priorität", async () => {
        await sendPushNotification(user, chat, message);
        const msg = pushes.sent[0];
        assert.equal(msg.token, "fcm-1");
        assert.deepEqual(Object.keys(msg.data).sort(), ["data", "iv", "tag", "type"], "sonst nichts im Klartext");
        assert.deepEqual(await content(), { ...message, chatName: "Team" });
        assert.equal(msg.android.priority, "HIGH");
        assert.equal(msg.notification, undefined, "kein Notification-Block (Data-only)");
    });

    it("lange Nachricht: gekürzte Vorschau innerhalb der 4096 Bytes von FCM", async () => {
        for (const char of ["a", "🌰", "\u0001"]) {
            pushes.sent.length = 0;
            await sendPushNotification(user, chat, { ...message, text: char.repeat(6000) });
            const size = Object.entries(pushes.sent[0].data).reduce((n, [k, v]) => n + Buffer.byteLength(k + v), 0);
            assert.ok(size <= 4096, `${size} Bytes`);
            const { text, truncated } = await content();
            assert.equal(truncated, true);
            assert.equal(text, char.repeat(200) + "…");
        }
    });

    it("alte App ohne Schlüssel: bisheriges Format ohne Text und Absender", async () => {
        await sendPushNotification({ fcmToken: "fcm-1" }, chat, message);
        assert.deepEqual(pushes.sent[0].data, { type: "new_message", chatName: "Team", chatId: "7", sentTimestamp: message.sentTimestamp });
    });

    it("FCM-Fehler werden geschluckt und geloggt", async () => {
        pushes.failNext = true;
        await assert.doesNotReject(sendPushNotification(user, chat, message));
        assert.ok(logs.some((l) => String(l[0]).includes("Error sending message")));
    });
});

describe("OtherUtil.broadcast", () => {
    const payload = (receivers) => ({
        header: "broadcast_message",
        body: { messageId: "m1", text: "hi", receiversList: receivers.map((userId) => ({ userId, received: false })) },
    });

    it("schickt nur an verbundene, authentifizierte Empfänger (verschlüsselt mit deren Key)", async () => {
        const bob = new FakeClient({ userId: "bob", ready: true });
        const carol = new FakeClient({ userId: "carol", ready: true });
        const notReady = new FakeClient({ userId: "dave", ready: false });
        const sender = new FakeClient({ userId: "alice", ready: true });

        await broadcast(fakeWss([bob, carol, notReady, sender]), payload(["bob", "dave"]));
        await until(() => bob.sent.length === 1, { label: "broadcast an bob" });

        assert.deepEqual(await bob.decrypted(0), payload(["bob", "dave"]));
        assert.equal(carol.sent.length, 0, "kein Empfänger");
        assert.equal(notReady.sent.length, 0, "nicht authentifiziert");
        assert.equal(sender.sent.length, 0);
    });

    it("ohne Empfänger wird nichts gesendet", async () => {
        const bob = new FakeClient({ userId: "bob", ready: true });
        await broadcast(fakeWss([bob]), payload([]));
        assert.equal(bob.sent.length, 0);
    });
});
