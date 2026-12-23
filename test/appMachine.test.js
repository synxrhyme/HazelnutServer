const { req, JWT_SECRET, ID, pushes, logged, resetCaptures } = require("./helpers/setup");
const { describe, it, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const { appMachine } = req("machines/appMachine.js");
const { StatusCodes } = req("schemes/StatusCodes.js");
const { generateAuthToken } = req("util/TokenGeneration.js");
const { aesGcmDecrypt } = req("util/CryptUtils.js");
const { createModels } = require("./helpers/fakeModel");
const { FakeClient, fakeWss, startActor, stateOf, statusOf, until, settle } = require("./helpers/fakes");

beforeEach(resetCaptures);

async function setup({ uniqueMessageId = false, chat = true } = {}) {
    const models = createModels({ uniqueMessageId });
    const { User, Chat } = models;
    const alice = await User.create({ userId: "u-a", username: "alice", fcmToken: "fcm-a", createdTimestamp: "t-a" });
    const bob = await User.create({ userId: "u-b", username: "bob", fcmToken: "fcm-b", createdTimestamp: "t-b" });
    await User.create({ userId: "u-c", username: "carol", fcmToken: "fcm-c", createdTimestamp: "t-c" });
    if (chat) {
        await Chat.create({ chatId: 0, chatName: "team", chatAuth: bcrypt.hashSync("pw", 4), users: [alice._id, bob._id], createdById: "u-a", createdByName: "alice", createdTimestamp: "t0" });
    }

    const client = new FakeClient({ userId: "u-a", ready: true });
    const bobClient = new FakeClient({ userId: "u-b", ready: true });
    const wss = fakeWss([client, bobClient]);
    const { actor, errors } = startActor(appMachine, {
        wss, client, jwtSecretKey: JWT_SECRET, identifier: ID,
        userModel: models.User, messageModel: models.Message, chatModel: models.Chat,
    });

    const tokens = { "u-a": generateAuthToken("u-a", JWT_SECRET), "u-b": generateAuthToken("u-b", JWT_SECRET), "u-c": generateAuthToken("u-c", JWT_SECRET) };
    const send = (header, body, { userId = "u-a", authToken = tokens[userId], extra = {} } = {}) =>
        actor.send({ type: "WS_MESSAGE_ENCRYPTED", parsed: { header, body, userId, authToken, ...extra } });

    /** Wartet auf die n-te Antwort und darauf, dass die Machine wieder in idle ist. */
    const reply = async (n = 1) => {
        await until(() => client.sent.length >= n && (stateOf(actor) === '"idle"' || statusOf(actor) !== "active"), { label: `${n}. Antwort` });
        return client.decrypted(n - 1);
    };
    const closedWith = async (errorState) => {
        await until(() => statusOf(actor) !== "active", { label: "Abbruch" });
        assert.equal(client.closed, true);
        assert.equal(statusOf(actor), "error", `Fehlerpfad error.${errorState}`);
    };
    return { ...models, alice, bob, client, bobClient, actor, errors, send, reply, closedWith, tokens };
}

const msgBody = (over = {}) => ({
    messageId: "0190a000-0000-7000-8000-000000000001", chatId: 0, senderId: "u-a", senderName: "alice",
    text: "Hallo", sentTimestamp: "2026-11-30T10:00:00.000Z", ...over,
});

describe("appMachine — create_chat", () => {
    it("neuer Name → 101 mit Chatdaten, chatId startet bei 0", async () => {
        const s = await setup({ chat: false });
        s.send("create_chat", { chatName: "neu", chatAuth: "geheim" });
        const res = await s.reply();
        assert.equal(res.header, "chat_creation_response");
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.deepEqual({ ...res.body, createdTimestamp: undefined }, {
            chatId: 0, chatName: "neu", chatAuth: "geheim", createdById: "u-a", createdByName: "alice", createdTimestamp: undefined,
        });
        assert.ok(!Number.isNaN(Date.parse(res.body.createdTimestamp)));
        assert.notEqual(s.Chat.rows[0].chatAuth, "geheim", "Passwort liegt nur als Hash in der DB");
        assert.equal(await bcrypt.compare("geheim", s.Chat.rows[0].chatAuth), true);
        assert.equal(stateOf(s.actor), '"idle"');
    });

    it("chatId zählt hoch (höchste + 1)", async () => {
        const s = await setup();
        s.send("create_chat", { chatName: "zwei", chatAuth: "x" });
        assert.equal((await s.reply(1)).body.chatId, 1);
        s.send("create_chat", { chatName: "drei", chatAuth: "x" });
        assert.equal((await s.reply(2)).body.chatId, 2);
    });

    it("existierender Name → 100, kein neuer Chat", async () => {
        const s = await setup();
        s.send("create_chat", { chatName: "team", chatAuth: "x" });
        assert.deepEqual(await s.reply(), { header: "chat_creation_response", statusCode: StatusCodes.CHAT_ALREADY_EXISTS });
        assert.equal(s.Chat.rows.length, 1);
    });

    it("Ersteller ist danach Mitglied des Chats", { todo: "users bleibt leer → Ersteller bekommt keine Broadcasts/Pushes, bis er selbst joint" }, async () => {
        const s = await setup({ chat: false });
        s.send("create_chat", { chatName: "neu", chatAuth: "x" });
        await s.reply();
        assert.deepEqual(s.Chat.rows[0].users, [s.alice._id]);
    });
});

it("appMachine — Konsole zeigt keine Texte, Chat-Passwörter, Hashes oder Tokens", async () => {
    const s = await setup();
    s.send("create_chat", { chatName: "neu", chatAuth: "PW-GEHEIM" });
    await s.reply(1);
    s.send("join_chat", { chatName: "neu", chatAuth: "PW-GEHEIM" }, { userId: "u-c" });
    await s.reply(2);
    s.send("new_message", msgBody({ text: "TEXT-GEHEIM" }));
    await s.reply(3);
    s.send("sync_messages", {});
    await s.reply(4);
    assert.match(logged(), /message_response/);
    for (const secret of ["PW-GEHEIM", "TEXT-GEHEIM", "$2", "fcm-", ...Object.values(s.tokens)]) {
        assert.ok(!logged().includes(secret), secret);
    }
});

describe("appMachine — join_chat", () => {
    it("unbekannter Chat → 200", async () => {
        const s = await setup();
        s.send("join_chat", { chatName: "gibtsnicht", chatAuth: "pw" });
        assert.deepEqual(await s.reply(), { header: "join_response", statusCode: StatusCodes.CHAT_NOT_FOUND });
    });

    it("falsches Passwort → 201", async () => {
        const s = await setup();
        s.send("join_chat", { chatName: "team", chatAuth: "falsch" }, { userId: "u-c" });
        assert.deepEqual(await s.reply(), { header: "join_response", statusCode: StatusCodes.CHAT_WRONG_PASSWORD });
    });

    it("chatAuth fehlt oder ist kein String → 201, der Hash selbst ist kein gültiges Passwort", async () => {
        const s = await setup();
        const attempts = [undefined, { $ne: null }, s.Chat.rows[0].chatAuth];
        for (const [i, chatAuth] of attempts.entries()) {
            s.send("join_chat", { chatName: "team", chatAuth }, { userId: "u-c" });
            assert.equal((await s.reply(i + 1)).statusCode, StatusCodes.CHAT_WRONG_PASSWORD);
        }
        assert.equal(s.Chat.rows[0].users.length, 2);
    });

    it("korrekt → 203 mit Mitgliederliste, User wird gespeichert", async () => {
        const s = await setup();
        s.client.userId = "u-c"; // Socket des Beitretenden (sonst käme auch der Join-Broadcast hier an)
        s.send("join_chat", { chatName: "team", chatAuth: "pw" }, { userId: "u-c" });
        const res = await s.reply();
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.equal(res.body.chatId, 0);
        assert.equal(res.body.chatName, "team");
        assert.equal(res.body.chatAuth, "pw", "Beitretender bekommt sein eingegebenes Passwort zurück, nicht den Hash");
        assert.deepEqual(res.body.users.map((u) => u.userId), ["u-a", "u-b", "u-c"]);
        assert.deepEqual(Object.keys(res.body.users[0]).sort(), ["joinedTimestamp", "lastSeen", "userId", "username"]);
        assert.equal(res.body.users[2].joinedTimestamp, "t-c", "joinedTimestamp = createdTimestamp des Users");
        assert.equal(s.Chat.rows[0].users.length, 3);
    });

    it("Beitretender bekommt den bisherigen Verlauf des Chats", async () => {
        const s = await setup();
        s.send("new_message", msgBody({ messageId: "0190a000-0000-7000-8000-000000000002", text: "zwei" }));
        await s.reply(1);
        s.send("new_message", msgBody());
        await s.reply(2);
        await s.Message.create({ ...msgBody({ messageId: "0190a000-0000-7000-8000-000000000009", chatId: 5, text: "anderer Chat" }), receivers: [] });

        s.send("join_chat", { chatName: "team", chatAuth: "pw" }, { userId: "u-c" });
        await s.reply(4); // 3. Frame ist chat_member_joined an alice
        const res = (await Promise.all([2, 3].map((i) => s.client.decrypted(i)))).find((m) => m.header === "join_response");
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.deepEqual(res.body.messages.map((m) => m.text), ["Hallo", "zwei"], "nur dieser Chat, nach messageId sortiert");
        assert.equal(res.body.hasMore, false);
        assert.deepEqual(Object.keys(res.body.messages[0]).sort(), ["chatId", "messageId", "senderId", "senderName", "sentTimestamp", "text"]);
    });

    it("schon Mitglied → 202, keine doppelte Mitgliedschaft", async () => {
        const s = await setup();
        s.send("join_chat", { chatName: "team", chatAuth: "pw" });
        assert.deepEqual(await s.reply(), { header: "join_response", statusCode: StatusCodes.CHAT_ALREADY_JOINED });
        assert.equal(s.Chat.rows[0].users.length, 2);
    });

    it("bestehende Mitglieder werden über den Beitritt informiert", async () => {
        const s = await setup();
        s.send("join_chat", { chatName: "team", chatAuth: "pw" }, { userId: "u-c" });
        await s.reply();
        await settle();
        assert.equal(s.bobClient.sent.length, 1);
        const msg = await s.bobClient.decrypted(0);
        assert.equal(msg.header, "chat_member_joined");
        assert.equal(msg.body.chatId, 0);
        assert.equal(msg.body.chatName, "team");
        assert.equal("chatAuth" in msg.body, false, "Passwort geht nicht an andere Mitglieder");
        assert.deepEqual(msg.body.user, { userId: "u-c", username: "carol", joinedTimestamp: "t-c", lastSeen: msg.body.user.lastSeen });
        assert.deepEqual(msg.body.receiversList.map((r) => r.userId), ["u-a", "u-b"]);
    });

    it("Beitretender bekommt nur join_response, keinen chat_member_joined", async () => {
        const s = await setup();
        s.client.userId = "u-c"; // Alice' Socket gehört in diesem Test dem Beitretenden
        s.send("join_chat", { chatName: "team", chatAuth: "pw" }, { userId: "u-c" });
        await s.reply();
        await settle();
        assert.equal(s.client.sent.length, 1);
    });
});

describe("appMachine — new_message", () => {
    it("speichert, antwortet 300, broadcastet an Empfänger und pusht", async () => {
        const s = await setup();
        s.send("new_message", msgBody());
        const res = await s.reply();

        assert.equal(res.header, "message_response");
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.deepEqual(res.body, msgBody());

        const stored = s.Message.rows[0];
        assert.equal(stored.messageId, msgBody().messageId);
        assert.deepEqual(stored.receivers.map((r) => r.userId), ["u-b"], "Sender ist kein Empfänger");
        assert.equal(stored.receivers[0].received, false);
        assert.ok(!Number.isNaN(Date.parse(stored.serverReceivedTimestamp)));

        await until(() => s.bobClient.sent.length === 1, { label: "Broadcast an bob" });
        const bc = await s.bobClient.decrypted(0);
        assert.equal(bc.header, "broadcast_message");
        assert.deepEqual({ ...bc.body, receiversList: undefined }, { ...msgBody(), receiversList: undefined });
        assert.deepEqual(bc.body.receiversList.map((r) => r.userId), ["u-b"]);

        await until(() => pushes.sent.length === 1, { label: "Push an bob" });
        assert.equal(pushes.sent[0].token, "fcm-b");
        assert.deepEqual(pushes.sent[0].data, { type: "new_message", chatName: "team", chatId: "0", sentTimestamp: msgBody().sentTimestamp });

        assert.equal(s.client.sent.length, 1, "Sender bekommt keinen Broadcast");
    });

    it("unbekannter Chat / ungültige chatId → CHAT_NOT_FOUND, Verbindung bleibt offen", async () => {
        const s = await setup();
        for (const [i, chatId] of [99, "0", { $gt: -1 }].entries()) {
            s.send("new_message", msgBody({ chatId }));
            const res = await s.reply(i + 1);
            assert.equal(res.header, "message_response");
            assert.equal(res.statusCode, StatusCodes.CHAT_NOT_FOUND);
            assert.equal(res.body.messageId, msgBody().messageId);
        }
        assert.equal(s.client.closed, false);
        assert.equal(s.Message.rows.length, 0);
    });

    it("doppelte messageId → 301 mit alter und neuer ID", async () => {
        const s = await setup();
        s.send("new_message", msgBody());
        await s.reply(1);
        s.send("new_message", msgBody({ text: "zweite" }));
        const res = await s.reply(2);
        assert.equal(res.statusCode, StatusCodes.MESSAGE_ID_TAKEN);
        assert.equal(res.body.oldMessageId, msgBody().messageId);
        assert.notEqual(res.body.newMessageId, msgBody().messageId);
        assert.match(res.body.newMessageId, /^[0-9a-f-]{36}$/);
        assert.equal(res.body.text, "zweite");
        assert.equal(s.Message.rows.length, 2);
    });

    it("messageId einer fremden Nachricht → eigene neue ID, fremder Text wird nicht zurückgegeben", async () => {
        const s = await setup();
        s.send("new_message", msgBody({ text: "von alice" }));
        await s.reply(1);
        s.send("new_message", msgBody({ senderId: "u-a", text: "von bob" }), { userId: "u-b" });
        await until(() => s.Message.rows.length === 2 && stateOf(s.actor) === '"idle"', { label: "gespeichert" });
        assert.deepEqual(s.Message.rows.map((m) => [m.senderId, m.text]), [["u-a", "von alice"], ["u-b", "von bob"]]);
        assert.notEqual(s.Message.rows[1].messageId, msgBody().messageId);
    });

    it("Nicht-Mitglied → NOT_CHAT_MEMBER, nichts gespeichert, kein Broadcast/Push", async () => {
        const s = await setup();
        // auch wenn sich carol als Mitglied alice ausgibt
        for (const [i, senderId] of ["u-c", "u-a"].entries()) {
            s.send("new_message", msgBody({ senderId }), { userId: "u-c" });
            const res = await s.reply(i + 1);
            assert.deepEqual(res, { header: "message_response", statusCode: StatusCodes.NOT_CHAT_MEMBER, body: { messageId: msgBody().messageId, chatId: 0 } });
        }
        await settle();
        assert.equal(s.Message.rows.length, 0);
        assert.equal(s.bobClient.sent.length, 0);
        assert.equal(pushes.sent.length, 0);
        assert.equal(s.client.closed, false);
    });

    it("gefälschter Absender wird durch den authentifizierten User ersetzt", async () => {
        const s = await setup();
        s.send("new_message", msgBody({ senderId: "u-b", senderName: "bob" }));
        const res = await s.reply();
        assert.deepEqual([res.body.senderId, res.body.senderName], ["u-a", "alice"]);
        assert.deepEqual([s.Message.rows[0].senderId, s.Message.rows[0].senderName], ["u-a", "alice"]);
        assert.deepEqual(s.Message.rows[0].receivers.map((r) => r.userId), ["u-b"]);
        await until(() => s.bobClient.sent.length === 1, { label: "Broadcast an bob" });
        const bc = await s.bobClient.decrypted(0);
        assert.deepEqual([bc.body.senderId, bc.body.senderName], ["u-a", "alice"]);
    });
});

describe("appMachine — received_message / sync_messages", () => {
    async function withMessage() {
        const s = await setup();
        s.send("new_message", msgBody());
        await s.reply(1);
        return s;
    }

    it("received_message (Server-Format body.messageId + body.receiverId) markiert als empfangen", async () => {
        const s = await withMessage();
        s.send("received_message", { messageId: msgBody().messageId, receiverId: "u-b" }, { userId: "u-b" });
        await until(() => s.Message.rows[0].receivers[0].received === true && stateOf(s.actor) === '"idle"', { label: "markiert" });
        const r = s.Message.rows[0].receivers[0];
        assert.ok(!Number.isNaN(Date.parse(r.receivedTimestamp)));
    });

    it("received_message im Client-Format (messageId top-level) funktioniert", async () => {
        const s = await withMessage();
        s.actor.send({ type: "WS_MESSAGE_ENCRYPTED", parsed: { header: "received_message", messageId: msgBody().messageId, userId: "u-b", authToken: s.tokens["u-b"] } });
        await settle(50);
        assert.equal(s.client.closed, false);
        assert.equal(s.Message.rows[0].receivers[0].received, true);
    });

    it("received_message bekommt keine Antwort (auch keinen leeren Frame)", async () => {
        const s = await withMessage();
        s.send("received_message", { messageId: msgBody().messageId, receiverId: "u-b" }, { userId: "u-b" });
        await until(() => stateOf(s.actor) === '"idle"' && s.Message.rows[0].receivers[0].received && s.client.sent.length >= 2, { label: "idle" });
        await settle(20);
        assert.equal(s.client.sent.length, 2, "nur message_receipts an den Absender");
        assert.equal((await s.client.decrypted(1)).header, "message_receipts");
    });

    it("sync_messages liefert nur nicht empfangene Nachrichten des Users", async () => {
        const s = await withMessage();
        s.send("new_message", msgBody({ messageId: "0190a000-0000-7000-8000-000000000002", text: "zwei" }));
        await s.reply(2);
        s.send("received_message", { messageId: msgBody().messageId, receiverId: "u-b" }, { userId: "u-b" });
        await until(() => s.Message.rows[0].receivers[0].received && stateOf(s.actor) === '"idle"', { label: "received" });

        s.send("sync_messages", {}, { userId: "u-b" });
        const res = await s.reply(4); // Frame 3 = message_receipts an den Absender
        assert.equal(res.header, "sync_messages_response");
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.deepEqual(res.body.messages.map((m) => m.text), ["zwei"]);
        assert.deepEqual(Object.keys(res.body.messages[0]).sort(), ["chatId", "messageId", "senderId", "senderName", "sentTimestamp", "text"], "Felder wie broadcast_message, ohne _id/receivers");
    });

    it("received_message mit messageIds-Liste markiert alle als empfangen", async () => {
        const s = await withMessage();
        s.send("new_message", msgBody({ messageId: "0190a000-0000-7000-8000-000000000002", text: "zwei" }));
        await s.reply(2);
        s.send("received_message", { messageIds: [msgBody().messageId, "0190a000-0000-7000-8000-000000000002"] }, { userId: "u-b" });
        await until(() => s.Message.rows.every((m) => m.receivers[0].received) && stateOf(s.actor) === '"idle"', { label: "alle markiert" });
        s.send("sync_messages", {}, { userId: "u-b" });
        assert.deepEqual((await s.reply(4)).body.messages, []); // Frame 3 = message_receipts an den Absender
    });

    it("received_message kann nicht für fremde Empfänger quittieren", async () => {
        const s = await withMessage();
        s.send("received_message", { messageId: msgBody().messageId, receiverId: "u-b" }, { userId: "u-c" });
        await until(() => stateOf(s.actor) === '"idle"', { label: "idle" });
        await settle(20);
        assert.equal(s.Message.rows[0].receivers[0].received, false);
    });

    // Dritter im Chat: Haken erst, wenn alle so weit sind
    async function withGroupMessage() {
        const s = await setup();
        s.Chat.rows[0].users.push(s.User.rows.find((u) => u.userId === "u-c")._id);
        s.send("new_message", msgBody());
        await s.reply(1);
        const ack = async (header, userId) => {
            const before = s.client.sent.length;
            s.send(header, { messageIds: [id] }, { userId });
            await until(() => stateOf(s.actor) === '"idle"', { label: header });
            await settle(20);
            return Promise.all(s.client.sent.slice(before).map((_, i) => s.client.decrypted(before + i)));
        };
        const receipts = (frames) => frames.filter((f) => f.header === "message_receipts").flatMap((f) => f.body.receipts);
        return { ...s, ack, receipts };
    }
    const id = msgBody().messageId;

    it("message_receipts geht an den Absender, sobald alle empfangen bzw. gelesen haben", async () => {
        const s = await withGroupMessage();
        const bobFrames = s.bobClient.sent.length;
        assert.deepEqual(s.receipts(await s.ack("received_message", "u-b")), [], "carol fehlt noch");
        assert.deepEqual(s.receipts(await s.ack("received_message", "u-c")), [{ messageId: id, status: 1 }]);
        assert.deepEqual(s.receipts(await s.ack("read_message", "u-b")), [{ messageId: id, status: 1 }]);
        assert.deepEqual(s.receipts(await s.ack("read_message", "u-c")), [{ messageId: id, status: 2 }]);
        assert.equal(s.bobClient.sent.length, bobFrames, "andere Mitglieder bekommen keine Quittungen");
    });

    it("read_message wird bestätigt und zählt auch ohne vorheriges received_message", async () => {
        const s = await withGroupMessage();
        const frames = await s.ack("read_message", "u-b");
        assert.deepEqual(frames, [{ header: "read_message_response", statusCode: StatusCodes.SUCCESS, body: { messageIds: [id] } }]);
        assert.equal(s.Message.rows[0].receivers.find((r) => r.userId === "u-b").received, true);
    });

    it("read_message von Nicht-Empfängern ändert nichts und meldet nichts", async () => {
        const s = await withMessage();
        s.send("read_message", { messageIds: [id] }, { userId: "u-c" });
        await s.reply(2);
        await settle(20);
        assert.equal(s.client.sent.length, 2, "nur die Bestätigung");
        assert.ok(!s.Message.rows[0].receivers[0].read);
    });

    it("sync_messages und fetch_history liefern dem Absender den verpassten Stand", async () => {
        const s = await withGroupMessage();
        await s.ack("read_message", "u-b");
        await s.ack("read_message", "u-c");
        const [sync] = await s.ack("sync_messages", "u-a");
        assert.deepEqual(sync.body.receipts, [{ messageId: id, status: 2 }]);
        const [syncBob] = await s.ack("sync_messages", "u-b");
        assert.deepEqual(syncBob.body.receipts, [], "nur eigene Nachrichten");
        s.send("fetch_history", { chatId: 0 });
        const history = await s.reply(s.client.sent.length + 1);
        assert.equal(history.body.messages[0].status, 2);
    });

    it("gelöschtes Konto blockiert den Haken nicht", async () => {
        const s = await withGroupMessage();
        await s.ack("read_message", "u-b");
        await s.ack("delete_account", "u-c");
        const [sync] = await s.ack("sync_messages", "u-a");
        assert.deepEqual(sync.body.receipts, [{ messageId: id, status: 2 }]);
    });

    it("sync_messages liefert die Mitglieder aller eigenen Chats (für verpasste Beitritte)", async () => {
        const s = await setup();
        await s.Chat.create({ chatId: 1, chatName: "andere", chatAuth: "pw", users: [s.alice._id], createdById: "u-a", createdByName: "alice", createdTimestamp: "t1" });
        // carol ist beigetreten, während bob offline war
        const carol = s.User.rows.find((u) => u.userId === "u-c");
        s.Chat.rows[0].users.push(carol._id);

        s.send("sync_messages", {}, { userId: "u-b" });
        const res = await s.reply(1);
        assert.deepEqual(res.body.messages, []);
        assert.deepEqual(res.body.chats.map((c) => c.chatId), [0], "nur Chat 0 (bob ist nicht in Chat 1)");
        assert.equal(res.body.chats[0].chatAuth, "", "weder Passwort noch Hash gehen an Mitglieder");
        assert.deepEqual(res.body.chats[0].users.map(({ userId, username, joinedTimestamp }) => ({ userId, username, joinedTimestamp })), [
            { userId: "u-a", username: "alice", joinedTimestamp: "t-a" },
            { userId: "u-b", username: "bob",   joinedTimestamp: "t-b" },
            { userId: "u-c", username: "carol", joinedTimestamp: "t-c" },
        ], "inkl. neuem Mitglied carol, Felder wie join_response");
        assert.ok("lastSeen" in res.body.chats[0].users[0]);
    });

    it("sync_messages für den Sender liefert nichts", async () => {
        const s = await withMessage();
        s.send("sync_messages", {});
        assert.deepEqual((await s.reply(2)).body.messages, []);
    });
});

describe("appMachine — Verlauf (join_chat / fetch_history)", () => {
    const mid = (i) => "0190a000-0000-7000-8000-" + String(i).padStart(12, "0");
    async function withHistory(n, receivers = [{ userId: "u-b", received: true, read: false }]) {
        const s = await setup();
        for (let i = 1; i <= n; i++) {
            await s.Message.create({ ...msgBody({ messageId: mid(i), text: "m" + i }), receivers });
        }
        return s;
    }
    const joinAsCarol = async (s) => {
        s.send("join_chat", { chatName: "team", chatAuth: "pw" }, { userId: "u-c" });
        await s.reply(2); // ein Frame ist chat_member_joined an alice
        const frames = await Promise.all([0, 1].map((i) => s.client.decrypted(i)));
        return frames.find((m) => m.header === "join_response");
    };

    it("join_response liefert nur die neuesten 50, aufsteigend, mit hasMore", async () => {
        const s = await withHistory(120);
        const res = await joinAsCarol(s);
        assert.equal(res.body.messages.length, 50);
        assert.equal(res.body.messages[0].text, "m71");
        assert.equal(res.body.messages[49].text, "m120");
        assert.equal(res.body.hasMore, true);
    });

    it("fetch_history blättert lückenlos bis zum Anfang", async () => {
        const s = await withHistory(120);
        await joinAsCarol(s);
        let before = mid(71);
        const seen = [];
        for (let page = 0; page < 5; page++) {
            s.send("fetch_history", { chatId: 0, beforeMessageId: before }, { userId: "u-c" });
            const res = await s.reply(3 + page);
            assert.equal(res.header, "fetch_history_response");
            assert.equal(res.statusCode, StatusCodes.SUCCESS);
            assert.equal(res.body.chatId, 0);
            seen.unshift(...res.body.messages.map((m) => m.text));
            if (!res.body.hasMore) break;
            before = res.body.messages[0].messageId;
        }
        assert.deepEqual(seen, Array.from({ length: 70 }, (_, i) => "m" + (i + 1)));
    });

    it("limit: Standard 50, höchstens 100, mindestens 1", async () => {
        const s = await withHistory(120);
        const cases = [[undefined, 50, 1], [500, 100, 2], [0, 50, 3], [3, 3, 4]];
        for (const [limit, expected, n] of cases) {
            s.send("fetch_history", { chatId: 0, beforeMessageId: mid(121), limit });
            const res = await s.reply(n);
            assert.equal(res.body.messages.length, expected, "limit " + limit);
            assert.equal(res.body.messages.at(-1).text, "m120");
        }
    });

    it("ohne beforeMessageId → neueste Seite; nichts älteres → leer, hasMore false", async () => {
        const s = await withHistory(3);
        s.send("fetch_history", { chatId: 0 });
        const res = await s.reply(1);
        assert.deepEqual(res.body.messages.map((m) => m.text), ["m1", "m2", "m3"]);
        assert.equal(res.body.hasMore, false);
        s.send("fetch_history", { chatId: 0, beforeMessageId: mid(1) });
        const empty = await s.reply(2);
        assert.deepEqual(empty.body.messages, []);
        assert.equal(empty.body.hasMore, false);
    });

    it("Nicht-Mitglied → NOT_CHAT_MEMBER ohne Nachrichten, Verbindung bleibt offen", async () => {
        const s = await withHistory(3);
        s.send("fetch_history", { chatId: 0 }, { userId: "u-c" });
        const res = await s.reply(1);
        assert.equal(res.statusCode, StatusCodes.NOT_CHAT_MEMBER);
        assert.equal(res.body.messages, undefined);
        assert.equal(s.client.closed, false);
    });

    it("unbekannter Chat / ungültige chatId → CHAT_NOT_FOUND", async () => {
        const s = await withHistory(1);
        s.send("fetch_history", { chatId: 99 });
        assert.equal((await s.reply(1)).statusCode, StatusCodes.CHAT_NOT_FOUND);
        s.send("fetch_history", { chatId: "0" });
        assert.equal((await s.reply(2)).statusCode, StatusCodes.CHAT_NOT_FOUND);
    });

    it("beforeMessageId als Objekt wird ignoriert (kein Operator-Einschleusen)", async () => {
        const s = await withHistory(3);
        s.send("fetch_history", { chatId: 0, beforeMessageId: { "$gt": "" } });
        const res = await s.reply(1);
        assert.equal(res.statusCode, StatusCodes.SUCCESS);
        assert.equal(res.body.messages.length, 3);
    });

    const joinFrames = async (s, frames) => {
        s.send("join_chat", { chatName: "team", chatAuth: "pw" }, { userId: "u-c" });
        await until(() => s.client.sent.length >= frames, { label: "Frames nach Beitritt" });
        await settle();
        return Promise.all(s.client.sent.map((_, i) => s.client.decrypted(i)));
    };

    it("Nachricht ohne Empfänger gilt nach dem Beitritt als empfangen, nach dem Lesen als gelesen", async () => {
        const s = await withHistory(2, []);
        const frames = await joinFrames(s, 3); // chat_member_joined, message_receipts, join_response
        const receipts = frames.find((m) => m.header === "message_receipts");
        assert.deepEqual(receipts.body.receipts, [{ messageId: mid(1), status: 1 }, { messageId: mid(2), status: 1 }]);
        assert.deepEqual(receipts.body.receiversList, [{ userId: "u-a" }]);
        assert.deepEqual(s.Message.rows[0].receivers.map((r) => [r.userId, r.received, r.read]), [["u-c", true, false]]);

        s.send("sync_messages", {}, { userId: "u-c" });
        assert.deepEqual((await s.reply(4)).body.messages, [], "nicht noch einmal als neu zustellen");

        s.send("read_message", { messageIds: [mid(1)] }, { userId: "u-c" });
        await until(() => s.client.sent.length >= 6, { label: "Lesebestätigung" });
        const after = await Promise.all([4, 5].map((i) => s.client.decrypted(i)));
        assert.deepEqual(after.find((m) => m.header === "message_receipts").body.receipts, [{ messageId: mid(1), status: 2 }]);
    });

    it("Beitritt ändert Nachrichten mit Empfängern nicht (gelesen bleibt gelesen, offen bleibt offen)", async () => {
        const s = await setup();
        const bob = (over) => [{ userId: "u-b", received: true, read: true, ...over }];
        await s.Message.create({ ...msgBody({ messageId: mid(1) }), receivers: bob() });
        await s.Message.create({ ...msgBody({ messageId: mid(2) }), receivers: bob({ received: false, read: false }) });
        const before = structuredClone(s.Message.rows);
        const frames = await joinFrames(s, 2);
        assert.equal(frames.some((m) => m.header === "message_receipts"), false);
        assert.deepEqual(s.Message.rows, before);
    });

    it("eigene Nachrichten ohne Empfänger werden beim Laden nicht als empfangen markiert", async () => {
        const s = await withHistory(1, []);
        s.send("fetch_history", { chatId: 0 });
        assert.equal((await s.reply(1)).body.messages[0].status, 0);
        assert.deepEqual(s.Message.rows[0].receivers, []);
    });
});

describe("appMachine — Auth pro Nachricht", () => {
    const expired = () => jwt.sign({ userId: "u-a", exp: Math.floor(Date.now() / 1000) - 5 }, JWT_SECRET);
    const cases = [
        ["abgelaufener Token", () => ({ authToken: expired() }), StatusCodes.AUTH_TOKEN_EXPIRED],
        ["kaputter Token", () => ({ authToken: "kaputt" }), StatusCodes.AUTH_TOKEN_INVALID],
        ["Token eines anderen Users", (s) => ({ authToken: s.tokens["u-b"] }), StatusCodes.AUTH_TOKEN_INVALID],
        ["unbekannter User", () => ({ userId: "ghost", authToken: generateAuthToken("ghost", JWT_SECRET) }), StatusCodes.AUTH_USER_NOT_FOUND],
    ];

    for (const [name, creds, code] of cases) {
        it(`${name} → Antwort-Header der Aktion, statusCode ${code}, action ohne Credentials, dann authRequired`, async () => {
            const s = await setup();
            s.send("create_chat", { chatName: "x", chatAuth: "y" }, creds(s));
            await until(() => statusOf(s.actor) !== "active", { label: "Ende" });

            assert.equal(statusOf(s.actor), "done");
            assert.equal(stateOf(s.actor), '"authRequired"');
            assert.deepEqual(await s.client.decrypted(0), {
                header: "chat_creation_response",
                statusCode: code,
                action: { header: "create_chat", body: { chatName: "x", chatAuth: "y" } },
            });
            assert.equal(s.Chat.rows.length, 1, "kein Chat angelegt");
            assert.equal(s.client.closed, false, "Verbindung bleibt für den Refresh offen");
        });
    }

    for (const [header, responseHeader] of [["join_chat", "join_response"], ["new_message", "message_response"], ["received_message", "received_message_response"], ["sync_messages", "sync_messages_response"]]) {
        it(`${header} mit abgelaufenem Token → Header ${responseHeader}`, async () => {
            const s = await setup();
            s.send(header, {}, { authToken: expired() });
            await until(() => s.client.sent.length === 1, { label: "Antwort" });
            const res = await s.client.decrypted(0);
            assert.equal(res.header, responseHeader);
            assert.equal(res.statusCode, StatusCodes.AUTH_TOKEN_EXPIRED);
        });
    }

    it("DB-Fehler bei der Auth → UNKNOWN_ERROR, Machine bleibt in idle", async () => {
        const s = await setup();
        const origFindOne = s.User.findOne.bind(s.User);
        s.User.findOne = () => { throw new Error("db down"); };
        s.send("create_chat", { chatName: "x", chatAuth: "y" });
        await until(() => s.client.sent.length === 1 && stateOf(s.actor) === '"idle"', { label: "Antwort" });
        assert.equal((await s.client.decrypted(0)).statusCode, StatusCodes.UNKNOWN_ERROR);
        s.User.findOne = origFindOne;
    });
});

describe("appMachine — Routing & Ablauf", () => {
    it("unbekannter Header → Verbindung wird geschlossen", async () => {
        const s = await setup();
        s.send("foo", {});
        await s.closedWith("unknownRequest");
    });

    it("mehrere Befehle nacheinander werden alle beantwortet", async () => {
        const s = await setup({ chat: false });
        s.send("create_chat", { chatName: "a", chatAuth: "x" });
        await s.reply(1);
        s.send("join_chat", { chatName: "a", chatAuth: "x" }); // Ersteller ist schon Mitglied
        assert.equal((await s.reply(2)).statusCode, StatusCodes.CHAT_ALREADY_JOINED);
        s.send("new_message", msgBody());
        assert.equal((await s.reply(3)).statusCode, StatusCodes.SUCCESS);
    });

    it("schnell hintereinander gesendete Befehle gehen nicht verloren", async () => {
        const s = await setup({ chat: false });
        s.send("create_chat", { chatName: "a", chatAuth: "x" });
        s.send("create_chat", { chatName: "b", chatAuth: "x" });
        await until(() => s.client.sent.length >= 1 && stateOf(s.actor) === '"idle"', { label: "erste Antwort" });
        await settle(50);
        assert.equal(s.Chat.rows.length, 2);
    });
});

describe("appMachine — delete_account", () => {
    it("löscht User, Mitgliedschaften und eigene Nachrichten; andere bleiben", async () => {
        const s = await setup();
        await s.Message.create({ ...msgBody(), receivers: [] });
        await s.Message.create({ ...msgBody({ messageId: "0190a000-0000-7000-8000-000000000002", senderId: "u-b", senderName: "bob" }), receivers: [] });
        s.send("delete_account", {});
        assert.deepEqual(await s.reply(), { header: "delete_account_response", statusCode: StatusCodes.SUCCESS });
        assert.equal(await s.User.findOne({ userId: "u-a" }), null);
        assert.ok(await s.User.findOne({ userId: "u-b" }));
        assert.deepEqual(s.Chat.rows[0].users, [s.bob._id]);
        assert.deepEqual(s.Message.rows.map((m) => m.senderId), ["u-b"]);
    });

    it("ohne gültigen Token wird nichts gelöscht", async () => {
        const s = await setup();
        s.send("delete_account", {}, { authToken: "kaputt" });
        const res = await s.reply();
        assert.equal(res.statusCode, StatusCodes.AUTH_TOKEN_INVALID);
        assert.ok(await s.User.findOne({ userId: "u-a" }));
    });
});

describe("appMachine — set_push", () => {
    it("null widerruft: Token weg, neue Nachrichten lösen keinen Push aus", async () => {
        const s = await setup();
        s.send("set_push", { fcmToken: null }, { userId: "u-b" });
        assert.deepEqual(await s.reply(1), { header: "set_push_response", statusCode: StatusCodes.SUCCESS, body: { fcmToken: null, pushKeySaved: false } });
        assert.equal((await s.User.findOne({ userId: "u-b" })).fcmToken, null);

        s.send("new_message", msgBody());
        await s.reply(2);
        await settle();
        assert.equal(pushes.sent.length, 0);
    });

    it("Token schaltet ein und wird einem alten Konto auf dem Gerät weggenommen", async () => {
        const s = await setup();
        s.send("set_push", { fcmToken: "fcm-b" });
        assert.equal((await s.reply()).body.fcmToken, "fcm-b");
        assert.equal((await s.User.findOne({ userId: "u-a" })).fcmToken, "fcm-b");
        assert.equal((await s.User.findOne({ userId: "u-b" })).fcmToken, null);
    });

    it("mit pushKey kommen neue Nachrichten verschlüsselt an, ein ungültiger wird nicht gespeichert", async () => {
        const s = await setup();
        const key = Buffer.alloc(32, 7);
        s.send("set_push", { fcmToken: "fcm-b", pushKey: "kaputt" }, { userId: "u-b" });
        assert.equal((await s.reply(1)).body.pushKeySaved, false);
        assert.equal((await s.User.findOne({ userId: "u-b" })).pushKey, null);
        s.send("set_push", { fcmToken: "fcm-b", pushKey: key.toString("base64") }, { userId: "u-b" });
        assert.equal((await s.reply(2)).body.pushKeySaved, true);

        s.send("new_message", msgBody());
        await until(() => pushes.sent.length === 1, { label: "Push an bob" });
        const { iv, data, tag } = pushes.sent[0].data;
        assert.deepEqual(JSON.parse(await aesGcmDecrypt(key, iv, data, tag)), { ...msgBody(), chatName: "team" });
    });

    it("ungültiges Token ändert nichts", async () => {
        const s = await setup();
        for (const [i, bad] of ["", " ", 5, { $ne: null }].entries()) {
            s.send("set_push", { fcmToken: bad });
            assert.equal((await s.reply(i + 1)).statusCode, StatusCodes.FCM_TOKEN_MISSING);
        }
        assert.equal((await s.User.findOne({ userId: "u-a" })).fcmToken, "fcm-a");
    });
});
