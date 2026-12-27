const { req } = require("./helpers/setup");
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");

const { StatusCodes, ResponseHeaders } = req("schemes/StatusCodes.ts");
const { UserScheme } = req("schemes/UserScheme.ts");
const { ChatScheme } = req("schemes/ChatScheme.ts");
const { MessageScheme } = req("schemes/MessageScheme.ts");

// Eigene Connection ohne connect(): Dokumente lassen sich bauen, ohne DB zu berühren.
const conn = mongoose.createConnection();
const User = conn.model("User", UserScheme);
const Chat = conn.model("Chat", ChatScheme);
const Message = conn.model("Message", MessageScheme);

describe("StatusCodes (Wire-Vertrag mit status_codes.dart)", () => {
    it("Werte sind exakt festgelegt (nur ergänzen, nie umnummerieren)", () => {
        // Identisch zu packages/hazelnut_shared/lib/status_codes.dart im Client halten!
        assert.deepEqual({ ...StatusCodes }, {
            SUCCESS: 0,
            AUTH_USER_NOT_FOUND: 1,
            AUTH_TOKEN_INVALID: 2,
            AUTH_TOKEN_EXPIRED: 3,
            UNKNOWN_ERROR: 4,
            USERNAME_TAKEN: 5,
            APP_ALREADY_REGISTERED: 6,
            FCM_TOKEN_MISSING: 7,
            VERSION_INCOMPATIBLE: 8,
            CHAT_ALREADY_EXISTS: 100,
            CHAT_NOT_FOUND: 200,
            CHAT_WRONG_PASSWORD: 201,
            CHAT_ALREADY_JOINED: 202,
            MESSAGE_ID_TAKEN: 301,
            NOT_CHAT_MEMBER: 400,
        });
    });

    it("jede Zahl steht für genau eine Bedeutung", () => {
        const values = Object.values(StatusCodes);
        assert.equal(new Set(values).size, values.length);
    });

    it("ist eingefroren", () => {
        assert.ok(Object.isFrozen(StatusCodes));
        assert.ok(Object.isFrozen(ResponseHeaders));
    });

    it("ResponseHeaders decken alle App-Befehle ab", () => {
        assert.deepEqual({ ...ResponseHeaders }, {
            create_chat: "chat_creation_response",
            join_chat: "join_response",
            new_message: "message_response",
            received_message: "received_message_response",
            read_message: "read_message_response",
            sync_messages: "sync_messages_response",
            fetch_history: "fetch_history_response",
            delete_account: "delete_account_response",
            set_push: "set_push_response",
        });
    });
});

describe("UserScheme", () => {
    it("Defaults: online=false, lastSeen=ISO-Zeitstempel", () => {
        const u = new User({ userId: "u1" });
        assert.equal(u.online, false);
        assert.ok(!Number.isNaN(Date.parse(u.lastSeen)));
        assert.equal(u.lastSeen, new Date(u.lastSeen).toISOString());
    });

    it("hat die erwarteten Felder", () => {
        assert.deepEqual(
            Object.keys(UserScheme.paths).filter((p) => !p.startsWith("_")).sort(),
            ["createdTimestamp", "deviceKeyHash", "fcmToken", "lastSeen", "online", "pushKey", "userId", "username"],
        );
    });
});

describe("ChatScheme", () => {
    it("chatId ist Number, users sind ObjectId-Referenzen auf User", () => {
        assert.equal(ChatScheme.path("chatId").instance, "Number");
        assert.equal(ChatScheme.path("users").caster.instance, "ObjectId");
        assert.equal(ChatScheme.path("users").caster.options.ref, "User");
    });

    it("chatId-Strings werden zu Number gecastet", () => {
        assert.equal(new Chat({ chatId: "5" }).chatId, 5);
    });
});

describe("MessageScheme", () => {
    it("receivers-Einträge bekommen received=false, receivedTimestamp=null als Default", () => {
        const m = new Message({ messageId: "m", chatId: 1, receivers: [{ userId: "bob" }] });
        assert.equal(m.receivers[0].received, false);
        assert.equal(m.receivers[0].receivedTimestamp, null);
    });

    it("chatId ist Number, messageId String", () => {
        assert.equal(MessageScheme.path("chatId").instance, "Number");
        assert.equal(MessageScheme.path("messageId").instance, "String");
    });

    it("messageId ist eindeutig (unique-Index)", { todo: "kein unique-Index → doppelte messageIds werden gespeichert, MESSAGE_ID_TAKEN (301) kann nie auftreten" }, () => {
        assert.equal(MessageScheme.path("messageId").options.unique, true);
    });
});
