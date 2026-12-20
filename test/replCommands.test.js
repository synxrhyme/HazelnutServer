const { req } = require("./helpers/setup");
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { createReplHandler } = req("util/ReplCommands.js");
const { createModels } = require("./helpers/fakeModel");
const { FakeClient, fakeWss } = require("./helpers/fakes");

async function setup() {
    const models = createModels();
    const { User, Chat, Message } = models;
    const alice = await User.create({ userId: "u-alice", username: "alice" });
    const bob = await User.create({ userId: "u-bob", username: "bob" });
    await Chat.create({ chatId: 0, chatName: "team", chatAuth: "pw", users: [alice._id, bob._id] });
    await Chat.create({ chatId: 1, chatName: "other", chatAuth: "pw", users: [bob._id] });
    await Message.create({ messageId: "m1", chatId: 0, senderId: "u-alice", text: "hi" });
    await Message.create({ messageId: "m2", chatId: 0, senderId: "u-bob", text: "yo" });
    await Message.create({ messageId: "m3", chatId: 1, senderId: "u-bob", text: "x" });

    const out = [];
    const clients = [new FakeClient(), new FakeClient()];
    const wss = fakeWss(clients);
    const handle = createReplHandler({ wss, ...models, log: (...a) => out.push(a.join(" ")) });
    return { ...models, alice, bob, out, clients, handle };
}

describe("REPL: delete_user", () => {
    it("löscht User, entfernt ihn aus Chats und löscht seine Nachrichten", async () => {
        const s = await setup();
        await s.handle("delete_user alice");
        assert.equal(s.User.rows.some((u) => u.username === "alice"), false);
        assert.deepEqual(s.Chat.rows.find((c) => c.chatName === "team").users, [s.bob._id]);
        assert.deepEqual(s.Message.rows.map((m) => m.messageId), ["m2", "m3"]);
        assert.match(s.out.at(-1), /alice vollständig gelöscht/);
    });

    it("unbekannter User → Meldung, nichts gelöscht", async () => {
        const s = await setup();
        await s.handle("delete_user nobody");
        assert.equal(s.User.rows.length, 2);
        assert.match(s.out.at(-1), /nobody nicht gefunden/);
    });

    it("trimmt Eingabe", async () => {
        const s = await setup();
        await s.handle("   delete_user bob   ");
        assert.equal(s.User.rows.length, 1);
    });
});

describe("REPL: delete_chat", () => {
    it("löscht den Chat", async () => {
        const s = await setup();
        await s.handle("delete_chat team");
        assert.deepEqual(s.Chat.rows.map((c) => c.chatName), ["other"]);
        assert.match(s.out.at(-1), /team vollständig gelöscht/);
    });

    it("löscht auch die Nachrichten des Chats", { todo: "filtert Message.chatId (Number) mit chat._id (ObjectId) → Nachrichten bleiben liegen" }, async () => {
        const s = await setup();
        await s.handle("delete_chat team");
        assert.deepEqual(s.Message.rows.map((m) => m.messageId), ["m3"]);
    });

    it("unbekannter Chat → Meldung", async () => {
        const s = await setup();
        await s.handle("delete_chat nope");
        assert.equal(s.Chat.rows.length, 2);
        assert.match(s.out.at(-1), /nope nicht gefunden/);
    });
});

describe("REPL: delete_all", () => {
    it("leert alle drei Collections", async () => {
        const s = await setup();
        await s.handle("delete_all");
        assert.equal(s.User.rows.length + s.Chat.rows.length + s.Message.rows.length, 0);
        assert.match(s.out.at(-1), /Alle Daten vollständig gelöscht/);
    });
});

describe("REPL: reload", () => {
    it("trennt alle Clients mit Code 1000", async () => {
        const s = await setup();
        await s.handle("reload");
        for (const c of s.clients) assert.deepEqual(c.closeArgs, [1000, "Server reload"]);
        assert.ok(s.out.some((l) => /Alle Clients getrennt/.test(l)));
    });

    it("meldet danach keinen 'Unbekannter Befehl'", { todo: "fehlendes break → fällt in default durch" }, async () => {
        const s = await setup();
        await s.handle("reload");
        assert.equal(s.out.some((l) => /Unbekannter Befehl/.test(l)), false);
    });
});

describe("REPL: status", () => {
    it("meldet die Anzahl verbundener Clients", { todo: "wss.clients ist ein Set → .length ist undefined, sollte .size sein" }, async () => {
        const s = await setup();
        await s.handle("status");
        assert.match(s.out.at(-1), /2 Clients verbunden/);
    });
});

describe("REPL: unbekannter Befehl", () => {
    it("meldet den Befehl zurück", async () => {
        const s = await setup();
        await s.handle("foo bar");
        assert.equal(s.out.at(-1), "[cmd] Unbekannter Befehl: foo bar");
    });
});
