const { uuidv7 } = require("uuidv7");
const bcrypt = require("bcryptjs");
const { createMachine, fromPromise, assign } = require("xstate");
const { sendPushNotification, validPushKey, auth, broadcast, deleteUserData } = require("../util/OtherUtil");
const { aesGcmEncrypt } = require("../util/CryptUtils");
const { safeLog } = require("../util/ServerControl");
const { StatusCodes, ResponseHeaders } = require("../schemes/StatusCodes");

// Obergrenze für gepufferte Nachrichten pro Verbindung; darüber wird verworfen.
const MAX_QUEUED_MESSAGES = 200;

// bcrypt-Kostenfaktor für Chat-Passwörter
const CHAT_AUTH_ROUNDS = 10;

const HISTORY_PAGE_SIZE = 50;
const HISTORY_MAX_LIMIT = 100;

// shortcut: Quittungen beim Sync nur für die neuesten eigenen Nachrichten, bei Bedarf blättern
const SYNC_RECEIPTS_LIMIT = 200;

// Felder wie broadcast_message (ohne _id/receivers), damit der Client sie direkt speichern kann.
const cleanMessage = (m) => ({
    messageId:     m.messageId,
    chatId:        m.chatId,
    senderId:      m.senderId,
    senderName:    m.senderName,
    text:          m.text,
    sentTimestamp: m.sentTimestamp,
});

// Stand für den Absender: 0 = gesendet, 1 = von allen empfangen, 2 = von allen gelesen
const receiptStatus = (m) => {
    if (!m.receivers?.length) return 0;
    if (m.receivers.every(r => r.read)) return 2;
    return m.receivers.every(r => r.received) ? 1 : 0;
};

// Nur der Absender zeigt Haken an, also geht der neue Stand nur an ihn
function sendReceipts(wss, entries) {
    const bySender = new Map();
    for (const { senderId, messageId, status } of entries) {
        if (!bySender.has(senderId)) bySender.set(senderId, []);
        bySender.get(senderId).push({ messageId, status });
    }
    for (const [senderId, receipts] of bySender) {
        broadcast(wss, {
            header: "message_receipts",
            body: { receipts, receiversList: [{ userId: senderId }] }
        });
    }
}

// Eine Seite Verlauf: die neuesten `limit` Nachrichten vor beforeMessageId (UUIDv7 = zeitlich
// sortierbar), aufsteigend sortiert. Eine Nachricht mehr holen, um hasMore zu erkennen.
async function historyPage(wss, Message, chatId, beforeMessageId, limit, userId) {
    const filter = { chatId };
    if (beforeMessageId) filter.messageId = { $lt: beforeMessageId };
    const rows = await Message.find(filter).sort({ messageId: -1 }).limit(limit + 1).lean();
    const page = rows.slice(0, limit).reverse();

    // Beim Senden war sonst niemand im Chat: wer die Nachricht jetzt als Erster lädt, wird ihr Empfänger.
    // Nachrichten mit Empfängern bleiben unverändert, sonst fiele "gelesen" auf "empfangen" zurück.
    const adopted = page.filter(m => m.senderId !== userId && !m.receivers?.length);
    if (adopted.length > 0) {
        await Message.updateMany(
            { messageId: { $in: adopted.map(m => m.messageId) }, receivers: { $size: 0 } },
            { $set: { receivers: [{ userId, received: true, receivedTimestamp: new Date().toISOString(), read: false }] } }
        );
        sendReceipts(wss, adopted.map(m => ({ senderId: m.senderId, messageId: m.messageId, status: 1 })));
    }

    return {
        messages: page.map(m =>
            // Haken nur für eigene Nachrichten
            m.senderId === userId ? { ...cleanMessage(m), status: receiptStatus(m) } : cleanMessage(m)),
        hasMore:  rows.length > limit,
    };
}

const appMachine = createMachine(
    {
        id: 'app',
        initial: 'idle',

        context: ({ input }) => ({
            wss:          input.wss          ?? undefined,
            client:       input.client       ?? undefined,
            dbConnection: input.dbConnection ?? undefined,
            jwtSecretKey: input.jwtSecretKey ?? undefined,

            currentMessage: null,
            pendingPayload: null,

            // Nachrichten, die während einer laufenden Verarbeitung ankommen, werden hier
            // gepuffert und danach der Reihe nach abgearbeitet (vorher: verworfen).
            incoming:       null,
            queue:          [],

            userModel:    input.userModel    ?? undefined,
            messageModel: input.messageModel ?? undefined,
            chatModel:    input.chatModel    ?? undefined,
        }),

        // Greift in allen Zuständen außer idle (idle behandelt das Event selbst).
        on: {
            WS_MESSAGE_ENCRYPTED: {
                guard: ({ context }) => context.queue.length < MAX_QUEUED_MESSAGES,
                actions: assign({ queue: ({ context, event }) => [...context.queue, event.parsed] })
            }
        },

        states: {
            idle: {
                entry: [
                    () => safeLog("Waiting for app request..."),
                    assign({ currentMessage: null, pendingPayload: null, incoming: null })
                ],
                always: {
                    guard: ({ context }) => context.queue.length > 0,
                    target: "processingMessage",
                    actions: assign({
                        incoming: ({ context }) => context.queue[0],
                        queue:    ({ context }) => context.queue.slice(1),
                    })
                },
                on: {
                    WS_MESSAGE_ENCRYPTED: {
                        target: "processingMessage",
                        actions: assign({ incoming: ({ event }) => event.parsed })
                    }
                }
            },

            processingMessage: {
                initial: "authenticating",
                states: {
                    authenticating: {
                        invoke: {
                            src: "authenticatingMessage",
                            input: ({ context }) => ({
                                userModel: context.userModel,
                                chatModel: context.chatModel,
                                data: context.incoming
                            }),
                            onDone: [
                                {
                                    // Token abgelaufen/ungültig, User unbekannt → Antwort senden,
                                    // dann zurück in die Auth-Phase (dort wird refresh_request bedient)
                                    guard: ({ event }) => event.output.returnToAuth === true,
                                    target: "#app.sendingTokenExpired",
                                    actions: assign({
                                        pendingPayload: ({ event }) => event.output.payload
                                    })
                                },
                                {
                                    guard: ({ event }) => event.output.needsResponse === true,
                                    target: "#app.sendingResponse",
                                    actions: assign({
                                        pendingPayload: ({ event }) => event.output.payload
                                    })
                                },
                                {
                                    target: "routing",
                                    actions: assign({
                                        currentMessage: ({ event }) => event.output.message
                                    })
                                }
                            ],
                            onError: "#app.error.authFailed"
                        }
                    },

                    routing: {
                        always: [
                            {
                                guard: ({ context }) => context.currentMessage?.header === "create_chat",
                                target: "#app.creatingChat"
                            },
                            {
                                guard: ({ context }) => context.currentMessage?.header === "join_chat",
                                target: "#app.addingUserToChat"
                            },
                            {
                                guard: ({ context }) => context.currentMessage?.header === "new_message",
                                target: "#app.handlingNewMessage"
                            },
                            {
                                guard: ({ context }) => ["received_message", "read_message"].includes(context.currentMessage?.header),
                                target: "#app.handlingReceivedMessage"
                            },
                            {
                                guard: ({ context }) => context.currentMessage?.header === "sync_messages",
                                target: "#app.syncingMessages"
                            },
                            {
                                guard: ({ context }) => context.currentMessage?.header === "fetch_history",
                                target: "#app.fetchingHistory"
                            },
                            {
                                guard: ({ context }) => context.currentMessage?.header === "delete_account",
                                target: "#app.deletingAccount"
                            },
                            {
                                guard: ({ context }) => context.currentMessage?.header === "set_push",
                                target: "#app.settingPush"
                            },
                            { target: "#app.error.unknownRequest" }
                        ]
                    },
                }
            },

            creatingChat: {
                invoke: {
                    id: "creatingChat",
                    src: "createChat",
                    input: ({ context }) => ({
                        client:       context.client,
                        signupData:   context.signupData,
                        identifier:   context.identifier,
                        jwtSecretKey: context.jwtSecretKey,

                        data:         context.currentMessage,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: [
                        {
                            guard: ({ event }) => event.error?.code === "TOKEN_EXPIRED",
                            target: "sendingTokenExpired",
                            actions: assign({
                                pendingPayload: ({ event }) => event.error.payload
                            })
                        },
                        { 
                            target: "error.creatingChat",
                            actions: ({ event }) => console.error("creatingChat ERROR:", event) // ← hinzufügen
                        }
                    ]
                }
            },

            addingUserToChat: {
                invoke: {
                    id: "addingUserToChat",
                    src: "joinChat",
                    input: ({ context }) => ({
                        wss:          context.wss,

                        client:       context.client,
                        signupData:   context.signupData,
                        identifier:   context.identifier,
                        jwtSecretKey: context.jwtSecretKey,

                        data:         context.currentMessage,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: [
                        {
                            guard: ({ event }) => event.error?.code === "TOKEN_EXPIRED",
                            target: "sendingTokenExpired",
                            actions: assign({
                                pendingPayload: ({ event }) => event.error.payload
                            })
                        },
                        { target: "error.addingUserToChat" }
                    ]
                }
            },

            handlingNewMessage: {
                invoke: {
                    id: "handlingNewMessage",
                    src: "newMessage",
                    input: ({ context }) => ({
                        wss:          context.wss,

                        client:       context.client,
                        signupData:   context.signupData,
                        identifier:   context.identifier,
                        jwtSecretKey: context.jwtSecretKey,

                        data:         context.currentMessage,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: [
                        {
                            guard: ({ event }) => event.error?.code === "TOKEN_EXPIRED",
                            target: "sendingTokenExpired",
                            actions: assign({
                                pendingPayload: ({ event }) => event.error.payload
                            })
                        },
                        { target: "error.handlingNewMessage" }
                    ]
                }
            },

            handlingReceivedMessage: {
                invoke: {
                    id: "handlingReceivedMessage",
                    src: "receivedMessage",
                    input: ({ context }) => ({
                        wss:          context.wss,
                        client:       context.client,
                        signupData:   context.signupData,
                        identifier:   context.identifier,
                        jwtSecretKey: context.jwtSecretKey,

                        data:         context.currentMessage,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: [
                        {
                            guard: ({ event }) => event.error?.code === "TOKEN_EXPIRED",
                            target: "sendingTokenExpired",
                            actions: assign({
                                pendingPayload: ({ event }) => event.error.payload
                            })
                        },
                        { target: "error.handlingReceivedMessage" }
                    ]
                }
            },

            syncingMessages: {
                invoke: {
                    id: "syncingMessages",
                    src: "syncMessages",
                    input: ({ context }) => ({
                        client:       context.client,
                        signupData:   context.signupData,
                        identifier:   context.identifier,
                        jwtSecretKey: context.jwtSecretKey,

                        data:         context.currentMessage,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: [
                        {
                            guard: ({ event }) => event.error?.code === "TOKEN_EXPIRED",
                            target: "sendingTokenExpired",
                            actions: assign({
                                pendingPayload: ({ event }) => event.error.payload
                            })
                        },
                        { target: "error.syncingMessages" }
                    ]
                }
            },
            fetchingHistory: {
                invoke: {
                    id: "fetchingHistory",
                    src: "fetchHistory",
                    input: ({ context }) => ({
                        wss:          context.wss,
                        client:       context.client,
                        signupData:   context.signupData,
                        identifier:   context.identifier,
                        jwtSecretKey: context.jwtSecretKey,

                        data:         context.currentMessage,

                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: [
                        {
                            guard: ({ event }) => event.error?.code === "TOKEN_EXPIRED",
                            target: "sendingTokenExpired",
                            actions: assign({
                                pendingPayload: ({ event }) => event.error.payload
                            })
                        },
                        { target: "error.fetchingHistory" }
                    ]
                }
            },

            deletingAccount: {
                invoke: {
                    id: "deletingAccount",
                    src: "deleteAccount",
                    input: ({ context }) => ({
                        data:         context.currentMessage,
                        userModel:    context.userModel,
                        messageModel: context.messageModel,
                        chatModel:    context.chatModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: { target: "error.deletingAccount" }
                }
            },

            settingPush: {
                invoke: {
                    id: "settingPush",
                    src: "setPush",
                    input: ({ context }) => ({
                        data:      context.currentMessage,
                        userModel: context.userModel,
                    }),
                    onDone: {
                        target: "sendingResponse",
                        actions: assign({
                            pendingPayload: ({ event }) => event.output
                        })
                    },
                    onError: { target: "error.settingPush" }
                }
            },

            sendingTokenExpired: {
                invoke: {
                    src: fromPromise(async ({ input }) => {
                        const enc = await aesGcmEncrypt(
                            input.client.sessionKey,
                            JSON.stringify(input.payload)
                        );

                        input.client.send(JSON.stringify({
                            type: "enc",
                            iv: enc.iv,
                            data: enc.data,
                            tag: enc.tag
                        }));
                    }),
                    input: ({ context }) => ({
                        client:  context.client,
                        payload: context.pendingPayload
                    }),
                    // Final → mainMachine wechselt per onDone zurück in die Auth-Phase
                    onDone:  { target: 'authRequired' },
                    onError: { target: 'error.sendingResponseError' }
                }
            },

            authRequired: {
                type: 'final'
            },

            sendingResponse: {
                invoke: {
                    src: fromPromise(async ({ input }) => {
                        const replyPayload = input.payload;
                        // Befehle ohne fachliche Antwort (received_message) senden nichts
                        if (replyPayload == null) return;
                        safeLog("Command finished, sending encrypted response:", replyPayload.header, replyPayload.statusCode);

                        const encryptedReply = await aesGcmEncrypt(
                            input.client.sessionKey,
                            JSON.stringify(replyPayload)
                        );

                        input.client.send(JSON.stringify({
                            type: "enc",
                            iv: encryptedReply.iv,
                            data: encryptedReply.data,
                            tag: encryptedReply.tag
                        }));
                    }),
                    input: ({ context }) => ({
                        client:  context.client,
                        payload: context.pendingPayload
                    }),
                    onDone:  { target: "idle" },
                    onError: { target: "error.sendingResponseError" }
                }
            },

            error: {
                initial: "unknown",
                type: "final",
                states: {
                    unknown:                 {},
                    unknownRequest:          {},
                    authFailed:              {},
                    creatingChat:            {},
                    addingUserToChat:        {},
                    handlingNewMessage:      {},
                    handlingReceivedMessage: {},
                    syncingMessages:         {},
                    fetchingHistory:         {},
                    deletingAccount:         {},
                    settingPush:             {},
                    sendingResponseError:    {},
                },
                entry: ({ context, self }) => {
                    console.error("App Fehler:", self.getSnapshot().value);
                    context.client.close();
                    throw new Error(`App failed at state: ${self.getSnapshot().value}`);
                },
            }
        }
    },

    {
        actors: {
            authenticatingMessage: fromPromise(async ({ input }) => {
                safeLog("authenticating:", input.data?.header);
                
                const User = input.userModel;
                const { header, body, userId, authToken } = input.data;
                const authCode = await auth(User, userId, authToken);

                // Fehlerantworten tragen den regulären Antwort-Header der Aktion
                const errorPayload = (statusCode) => ({
                    header: ResponseHeaders[header] ?? "error_response",
                    statusCode,
                    // Originalanfrage ohne Credentials, damit der Client sie nach dem Refresh erneut senden kann
                    action: { header, body },
                });

                switch (authCode) {
                    case StatusCodes.SUCCESS:
                        return { needsResponse: false, message: input.data };

                    case StatusCodes.AUTH_TOKEN_EXPIRED:
                    case StatusCodes.AUTH_TOKEN_INVALID:
                    case StatusCodes.AUTH_USER_NOT_FOUND:
                        return { needsResponse: true, returnToAuth: true, payload: errorPayload(authCode) };

                    case StatusCodes.UNKNOWN_ERROR:
                        return { needsResponse: true, payload: errorPayload(authCode) };

                    default:
                        throw new Error(`Unexpected authCode: ${authCode}`);
                }
            }),

            createChat: fromPromise(async ({ input }) => {
                safeLog("User tries to create chatroom");

                const User = input.userModel;
                const Chat = input.chatModel;

                const userId = input.data.userId;
                const authCode = await auth(User, userId, input.data.authToken);

                safeLog("User creates new chatroom");

                const now = new Date().toISOString();
                const user = await User.findOne({ userId: userId });

                if (!user) {
                    throw new Error("Invalid user!");
                }
            
                if (await Chat.findOne({ chatName: input.data.body.chatName }) != null) {
                    safeLog("Chat existiert schon");
                
                    return {
                        header: "chat_creation_response",
                        statusCode: StatusCodes.CHAT_ALREADY_EXISTS
                    }
                }

                else {
                    let chatId = 0;
                    const latestChat = await Chat.findOne().sort({ chatId: -1 });
                
                    if (latestChat != null) {
                        chatId = latestChat.chatId + 1;
                    }
                
                    await Chat.create({
                        chatId:           chatId,
                        chatName:         input.data.body.chatName,
                        chatAuth:         await bcrypt.hash(input.data.body.chatAuth, CHAT_AUTH_ROUNDS),
                        users:            [user._id], // Ersteller ist Mitglied
                        createdById:      user.userId,
                        createdByName:    user.username,
                        createdTimestamp: now,
                    });
                
                    const createdChat = await Chat.findOne({ chatId });
                    safeLog("Created chat:", createdChat.chatId);
                
                    return {
                        header: "chat_creation_response",
                        statusCode: StatusCodes.SUCCESS,
                        body: {
                            chatId:           createdChat.chatId,
                            chatName:         createdChat.chatName,
                            chatAuth:         input.data.body.chatAuth, // nur Echo an den, der es eben eingegeben hat; die DB kennt nur den Hash
                            createdById:      createdChat.createdById,
                            createdByName:    createdChat.createdByName,
                            createdTimestamp: createdChat.createdTimestamp,
                        },
                    }
                }
            }), 

            joinChat: fromPromise(async ({ input }) => {
                safeLog("User tries to join chatroom");

                const User = input.userModel;
                const Chat = input.chatModel;
                
                const userId = input.data.userId;
                const authCode = await auth(User, userId, input.data.authToken);

                safeLog("User tries to join chatroom");

                const chatName = input.data.body.chatName;
                safeLog("chatName:", chatName);

                const chat = await Chat.findOne({ chatName: chatName });
                const user = await User.findOne({ userId: userId });

                if (chat == null) {
                    return {
                        header: "join_response",
                        statusCode: StatusCodes.CHAT_NOT_FOUND
                    }
                }

                else if (typeof input.data.body.chatAuth !== "string" || !await bcrypt.compare(input.data.body.chatAuth, chat.chatAuth)) {
                    return {
                        header: "join_response",
                        statusCode: StatusCodes.CHAT_WRONG_PASSWORD
                    }
                }

                // chat.users sind (nicht populierte) ObjectIds → per _id vergleichen
                else if (chat.users.some((u) => String(u?._id ?? u) === String(user._id))) {
                    return {
                        header: "join_response",
                        statusCode: StatusCodes.CHAT_ALREADY_JOINED
                    }
                }

                else {
                    chat.users.push(user._id);
                    await chat.save();

                    await chat.populate({ path: "users",  select: "userId username createdTimestamp lastSeen" });

                    const userList = chat.users.map(u => ({
                        userId:          u.userId,
                        username:        u.username,
                        joinedTimestamp: u.createdTimestamp,
                        lastSeen:        u.lastSeen
                    }));

                    safeLog(userList);

                    // Bestehende Mitglieder (ohne den Beitretenden) über den neuen User informieren.
                    // Nur verbundene Clients bekommen das (wie broadcast_message); Offline-Mitglieder
                    // holen es über body.chats in der sync_messages_response nach.
                    const newMember = userList.find(u => u.userId === user.userId);
                    const otherMembers = userList.filter(u => u.userId !== user.userId);

                    if (input.wss && otherMembers.length > 0) {
                        broadcast(input.wss, {
                            header: "chat_member_joined",
                            body: {
                                chatId:        chat.chatId,
                                chatName:      chat.chatName,
                                user:          newMember,
                                receiversList: otherMembers.map(u => ({ userId: u.userId })),
                            }
                        });
                    }

                    // Neueste Seite des Verlaufs für den Neuen; ältere per fetch_history.
                    const { messages, hasMore } = await historyPage(input.wss, input.messageModel, chat.chatId, null, HISTORY_PAGE_SIZE, userId);

                    return {
                        header: "join_response",
                        statusCode: StatusCodes.SUCCESS,
                        body: {
                            messages,
                            hasMore,
                            chatId:           chat.chatId,
                            chatName:         chat.chatName,
                            chatAuth:         input.data.body.chatAuth, // nur Echo an den, der es eben eingegeben hat; die DB kennt nur den Hash
                            users:            userList,
                            createdById:      chat.createdById,
                            createdByName:    chat.createdByName,
                            createdTimestamp: chat.createdTimestamp,
                        }
                    }
                }
            }),

            newMessage: fromPromise(async ({ input }) => {
                const userId = input.data.userId;
                const chatId = input.data.body.chatId;

                const User = input.userModel;
                const Chat = input.chatModel;
                const Message = input.messageModel;
                
                const authCode = await auth(User, userId, input.data.authToken);
                const now = new Date().toISOString();

                const reject = (statusCode) => ({
                    header: "message_response",
                    statusCode,
                    body: { messageId: input.data.body.messageId, chatId }
                });

                // Nur Number, sonst ließe sich ein Mongo-Operator einschleusen
                if (!Number.isInteger(chatId)) return reject(StatusCodes.CHAT_NOT_FOUND);

                const chat = await Chat.findOne({ chatId: chatId }).populate("users", "userId username");
                if (chat == null) return reject(StatusCodes.CHAT_NOT_FOUND);

                // Absender ist immer der authentifizierte User; body.senderId/senderName werden ignoriert
                const sender = chat.users.find(u => u.userId === userId);
                if (sender == null) return reject(StatusCodes.NOT_CHAT_MEMBER);

                const receiverIds = chat.users.map(u => u.userId).filter(id => id !== userId);

                let messageId = input.data.body.messageId;
                const existing = typeof messageId === "string" ? await Message.findOne({ messageId }).lean() : null;

                // Erneut gesendete Nachricht (Client-Reconnect, pending): nur bestätigen, nicht nochmal speichern/broadcasten
                if (existing != null && existing.senderId === userId && existing.chatId === chatId && existing.text === input.data.body.text) {
                    return {
                        header: "message_response",
                        statusCode: StatusCodes.SUCCESS,
                        body: cleanMessage(existing)
                    }
                }

                // ID fehlt oder gehört schon einer anderen Nachricht → neue vergeben
                if (existing != null || typeof messageId !== "string") messageId = uuidv7();

                const createdMessage = await Message.create({
                    messageId,
                    chatId,
                    senderId:                userId,
                    senderName:              sender.username,
                    text:                    input.data.body.text,
                    serverReceivedTimestamp: now,
                    sentTimestamp:           input.data.body.sentTimestamp,

                    receivers: receiverIds.map(id => ({
                        userId: id,
                        received: false,
                        receivedTimestamp: "",
                    })),
                });
                safeLog("Created message:", createdMessage.messageId);

                const broadcastPayload = {
                    header: "broadcast_message",
                    body: {
                        messageId:     createdMessage.messageId,
                        chatId:        createdMessage.chatId,
                        senderId:      createdMessage.senderId,
                        senderName:    createdMessage.senderName,
                        text:          createdMessage.text,
                        sentTimestamp: createdMessage.sentTimestamp,
                        receiversList: createdMessage.receivers,
                    }
                };

                broadcast(input.wss, broadcastPayload);
                
                for (var index in createdMessage.receivers) {
                    let receiver = createdMessage.receivers[index];
                    let _user = await User.findOne({ userId: receiver.userId });
                    if (!_user?.fcmToken) continue;
                
                    sendPushNotification(_user, chat, cleanMessage(createdMessage));
                }
                
                if (messageId == input.data.body.messageId) return {
                    header: "message_response",
                    statusCode: StatusCodes.SUCCESS,
                    body: {
                        messageId:     createdMessage.messageId,
                        chatId:        createdMessage.chatId,
                        senderId:      createdMessage.senderId,
                        senderName:    createdMessage.senderName,
                        text:          createdMessage.text,
                        sentTimestamp: createdMessage.sentTimestamp,
                    }
                }

                else return {
                    header: "message_response",
                    statusCode: StatusCodes.MESSAGE_ID_TAKEN,
                    body: {
                        oldMessageId:  input.data.body.messageId,
                        newMessageId:  createdMessage.messageId,
                        chatId:        createdMessage.chatId,
                        senderId:      createdMessage.senderId,
                        senderName:    createdMessage.senderName,
                        text:          createdMessage.text,
                        sentTimestamp: createdMessage.sentTimestamp,
                    }
                }
            }),

            receivedMessage: fromPromise(async ({ input }) => {
                const User = input.userModel;
                const Message = input.messageModel;
                
                const userId = input.data.userId;
                const authCode = await auth(User, userId, input.data.authToken);
                
                // Akzeptiert body.messageIds (Liste, z. B. nach sync_messages), body.messageId und
                // messageId top-level (älteres Client-Format). Empfänger ist immer der
                // authentifizierte User, body.receiverId wird nicht mehr gebraucht.
                const body = input.data.body ?? {};
                let messageIds = [];
                if (Array.isArray(body.messageIds)) messageIds = body.messageIds;
                else if (body.messageId != null)    messageIds = [body.messageId];
                else if (input.data.messageId != null) messageIds = [input.data.messageId];

                messageIds = messageIds.filter(id => typeof id === "string");
                const now = new Date().toISOString();

                // read_message läuft gleich, setzt aber zusätzlich "gelesen"
                const isRead = input.data.header === "read_message";
                const receipts = [];

                for (const messageId of messageIds) {
                    const filter = { messageId, "receivers.userId": userId };
                    await Message.updateOne(filter, {
                        $set: isRead
                            ? { "receivers.$.received": true, "receivers.$.read": true }
                            : { "receivers.$.received": true, "receivers.$.receivedTimestamp": now },
                    });

                    const message = await Message.findOne(filter).lean();
                    const status = message == null ? 0 : receiptStatus(message);
                    if (status > 0) receipts.push({ senderId: message.senderId, messageId, status });
                }
                sendReceipts(input.wss, receipts);

                // Bestätigung, damit der Client Gelesenes nach einem Verbindungsabbruch erneut meldet
                if (isRead) return {
                    header: "read_message_response",
                    statusCode: StatusCodes.SUCCESS,
                    body: { messageIds }
                };
            }),

            syncMessages: fromPromise(async ({ input }) => {
                const User = input.userModel;
                const Message = input.messageModel;
                
                const userId = input.data.userId;
                const authCode = await auth(User, userId, input.data.authToken);

                const missed = await Message.find({
                    receivers: { $elemMatch: { userId: userId, received: false } }
                })
                .sort({ messageId: 1 })
                .lean();

                const messages = missed.map(cleanMessage);

                // Haken der eigenen Nachrichten, die sich geändert haben können, während der User offline war
                const own = await Message.find({ senderId: userId })
                    .sort({ messageId: -1 })
                    .limit(SYNC_RECEIPTS_LIMIT)
                    .lean();
                const receipts = own
                    .map(m => ({ messageId: m.messageId, status: receiptStatus(m) }))
                    .filter(r => r.status > 0);

                // Aktuelle Mitglieder aller Chats des Users, damit Clients, die offline waren,
                // verpasste chat_member_joined nachholen können (Client ergänzt nur, idempotent).
                const user = await User.findOne({ userId: userId });
                const chatDocs = user == null ? [] : await input.chatModel
                    .find({ users: user._id })
                    .populate("users", "userId username createdTimestamp lastSeen")
                    .lean();

                const chats = chatDocs.map(c => ({
                    chatId:           c.chatId,
                    chatName:         c.chatName,
                    chatAuth:         "", // Klartext ist unbekannt; der Client braucht das Feld als String
                    createdById:      c.createdById,
                    createdByName:    c.createdByName,
                    createdTimestamp: c.createdTimestamp,
                    users:  c.users.map(u => ({
                        userId:          u.userId,
                        username:        u.username,
                        joinedTimestamp: u.createdTimestamp,
                        lastSeen:        u.lastSeen
                    }))
                }));

                return {
                    header: "sync_messages_response",
                    statusCode: StatusCodes.SUCCESS,
                    body: { messages, chats, receipts }
                }
            }),

            // Auth ist bereits in authenticatingMessage geprüft; userId ist damit der eigene User.
            deleteAccount: fromPromise(async ({ input }) => {
                const user = await input.userModel.findOne({ userId: input.data.userId });
                if (user == null) return { header: "delete_account_response", statusCode: StatusCodes.AUTH_USER_NOT_FOUND };
                await deleteUserData(input.userModel, input.chatModel, input.messageModel, user);
                return { header: "delete_account_response", statusCode: StatusCodes.SUCCESS };
            }),

            // Einwilligung in Push erteilen (fcmToken) oder widerrufen (null)
            setPush: fromPromise(async ({ input }) => {
                const User = input.userModel;
                const token = input.data.body?.fcmToken ?? null;
                if (token !== null && (typeof token !== "string" || token.trim() === "")) {
                    return { header: "set_push_response", statusCode: StatusCodes.FCM_TOKEN_MISSING };
                }
                // Ein Token gehört zu einem Gerät: ein altes Konto darauf bekommt keine Pushes mehr
                if (token !== null) await User.updateMany({ fcmToken: token }, { $set: { fcmToken: null, pushKey: null } });
                const pushKey = token === null ? null : validPushKey(input.data.body.pushKey);
                await User.updateOne({ userId: input.data.userId }, { $set: { fcmToken: token, pushKey } });
                return { header: "set_push_response", statusCode: StatusCodes.SUCCESS, body: { fcmToken: token, pushKeySaved: pushKey !== null } };
            }),

            fetchHistory: fromPromise(async ({ input }) => {
                const User = input.userModel;
                const Chat = input.chatModel;
                const Message = input.messageModel;

                const userId = input.data.userId;
                const authCode = await auth(User, userId, input.data.authToken);

                const body = input.data.body ?? {};
                const chatId = body.chatId;
                // Nur Strings, sonst ließe sich ein Mongo-Operator einschleusen
                const beforeMessageId = typeof body.beforeMessageId === "string" ? body.beforeMessageId : null;
                const limit = Math.min(Math.max(parseInt(body.limit, 10) || HISTORY_PAGE_SIZE, 1), HISTORY_MAX_LIMIT);

                const reply = (statusCode, extra = {}) => ({
                    header: "fetch_history_response",
                    statusCode,
                    body: { chatId, ...extra }
                });

                if (!Number.isInteger(chatId)) return reply(StatusCodes.CHAT_NOT_FOUND);

                const chat = await Chat.findOne({ chatId: chatId }).populate("users", "userId");
                if (chat == null) return reply(StatusCodes.CHAT_NOT_FOUND);
                if (!chat.users.some(u => u.userId === userId)) return reply(StatusCodes.NOT_CHAT_MEMBER);

                const page = await historyPage(input.wss, Message, chatId, beforeMessageId, limit, userId);
                return reply(StatusCodes.SUCCESS, page);
            })
        }
    }
);

module.exports = { appMachine };