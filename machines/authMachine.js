const jwt = require("jsonwebtoken");
const { createMachine, assign, fromPromise } = require("xstate");
const { aesGcmEncrypt, verifyDeviceKey } = require("../util/CryptUtils");
const { safeLog } = require("../util/ServerControl");
const { StatusCodes } = require("../schemes/StatusCodes");
const { generateAuthToken, generateUserID, isRefreshTokenValid } = require("../util/TokenGeneration");

async function sendEncrypted(client, payload) {
    const enc = await aesGcmEncrypt(client.sessionKey, JSON.stringify(payload));
    client.send(JSON.stringify({ type: "enc", iv: enc.iv, data: enc.data, tag: enc.tag }));
}

const isSuccess = ({ event }) => event.output?.statusCode === StatusCodes.SUCCESS;
const sendOutput = ({ event, context }) => {
    safeLog("Auth response:", event.output?.header, event.output?.statusCode);
    sendEncrypted(context.client, event.output)
        .catch((err) => console.error("Auth-Antwort konnte nicht gesendet werden:", err));
};

const authMachine = createMachine(
    {
        id: 'auth',
        initial: 'idle',

        context: ({ input }) => ({
            client:       input.client       ?? undefined,
            identifier:   input.identifier   ?? undefined,
            jwtSecretKey: input.jwtSecretKey ?? undefined,

            signupData: null,
            loginData: null,
            tokenRefreshData: null,

            userModel:    input.userModel    ?? undefined,
            messageModel: input.messageModel ?? undefined,
            chatModel:    input.chatModel    ?? undefined,
        }),

        states: {
            idle: {
                entry: () => safeLog("Waiting for authentication request..."),
                on: {
                    WS_MESSAGE_ENCRYPTED: [
                        {
                            guard: ({ event }) => event.parsed?.header === "auth" && event.parsed?.body?.type === "signup",
                            target: "waitingForSignup",
                        },
                        {
                            guard: ({ event }) => event.parsed?.header === "auth" && event.parsed?.body?.type === "login",
                            target: "authenticating",
                            actions: assign({
                                loginData: ({ event }) => event.parsed?.body
                            })
                        },
                        {
                            guard: ({ event }) => event.parsed?.header === "refresh_request",
                            target: "tokenRefresh",
                            actions: assign({
                                tokenRefreshData: ({ event }) => event.parsed?.body
                            })
                        },
                        {
                            target: "error.unknownRequest"
                        }
                    ]
                }
            },

            waitingForSignup: {
                entry: () => safeLog("Waiting for signup request..."),
                on: {
                    WS_MESSAGE_ENCRYPTED: {
                        guard: ({ event }) => event.parsed?.header === "auth_request" && event.parsed?.body?.type === "signup",
                        target: "signup",
                        actions: [
                            () => safeLog("Received signup request, processing..."),
                            assign({
                                signupData: ({ event }) => event.parsed?.body
                            })
                        ]
                    }
                }
            },

            signup: {
                invoke: {
                    id: "signup",
                    src: "signup",
                    input: ({ context }) => ({
                        client:       context.client,
                        signupData:   context.signupData,
                        jwtSecretKey: context.jwtSecretKey,
                        userModel:    context.userModel,
                    }),
                    onDone: [
                        // Erfolg → Client trennt und meldet sich mit den neuen Credentials neu an
                        { guard: isSuccess, target: 'authenticatedThroughSignup', actions: sendOutput },
                        // username_taken / app_already_registered → neuer Versuch mit auth_request
                        { target: 'waitingForSignup', actions: sendOutput }
                    ],
                    onError: 'error.signup'
                }
            },

            authenticating: {
                invoke: {
                    id: "authenticating",
                    src: "authenticating",
                    input: ({ context }) => ({
                        client:       context.client,
                        loginData:    context.loginData,
                        jwtSecretKey: context.jwtSecretKey,
                        userModel:    context.userModel,
                    }),
                    onDone: [
                        { guard: isSuccess, target: 'authenticated', actions: sendOutput },
                        // Token abgelaufen/ungültig → Client schickt refresh_request; User unbekannt → Client meldet ab
                        { target: 'idle', actions: sendOutput }
                    ],
                    onError: 'error.authenticating'
                }
            },

            tokenRefresh: {
                invoke: {
                    id: "tokenRefresh",
                    src: fromPromise(async ({ input }) => {
                        const User = input.userModel;

                        const userId = input.tokenRefreshData?.userId;
                        // Ohne userId würde Mongoose {userId: undefined} zu {} machen → erster User!
                        const user = (typeof userId === "string" && userId !== "") ? await User.findOne({ userId }) : null;
                        const now = new Date().toISOString();

                        if (user == null) {
                            return {
                                header: "refresh_response",
                                statusCode: StatusCodes.AUTH_USER_NOT_FOUND,
                                body: { timestamp: now }
                            };
                        }

                        const deviceKeyHash = verifyDeviceKey(input.tokenRefreshData, userId, input.client.sessionKey);
                        // Altes Konto ohne Geräteschlüssel: das Refresh-Token gilt noch, bis die App ihren Schlüssel mitschickt
                        const allowed = user.deviceKeyHash
                            ? deviceKeyHash === user.deviceKeyHash
                            : isRefreshTokenValid(input.tokenRefreshData.token, user.refreshToken);

                        if (allowed && !user.deviceKeyHash && deviceKeyHash) {
                            user.deviceKeyHash = deviceKeyHash;
                            user.refreshToken = undefined;
                            await user.save();
                        }

                        if (!allowed) {
                            return {
                                header: "refresh_response",
                                statusCode: StatusCodes.AUTH_TOKEN_INVALID,
                                body: { timestamp: now }
                            };
                        }

                        return {
                            header: "refresh_response",
                            statusCode: StatusCodes.SUCCESS,
                            body: {
                                authToken: generateAuthToken(userId, input.jwtSecretKey),
                                timestamp: now
                            }
                        };
                    }),
                    input: ({ context }) => ({
                        client:           context.client,
                        tokenRefreshData: context.tokenRefreshData,
                        jwtSecretKey:     context.jwtSecretKey,
                        userModel:        context.userModel,
                    }),
                    onDone: {
                        target: 'idle',
                        actions: sendOutput
                    },
                    onError: 'error.refresh'
                }
            },

            authenticatedThroughSignup: {
                type: 'final'
            },

            authenticated: {
                type: 'final'
            },

            error: {
                initial: "unknown",
                type: "final",
                states: {
                    unknown:            {},
                    unknownRequest:     {},
                    signup:             {},
                    authenticating:     {},
                    refresh:            {},
                },
                entry: ({ context, self }) => {
                    console.error("Auth Fehler:", self.getSnapshot().value);
                    context.client.close();
                    throw new Error(`Auth failed at state: ${self.getSnapshot().value}`);
                }
            }
        }
    },
    {
        actors: {
            signup: fromPromise(async ({ input }) => {
                try {
                    safeLog("Processing signup...");
                    const User = input.userModel;

                    // userId wird aus dem FCM-Token abgeleitet und ein Token = ein Account: leeres Token würde mit dem ersten tokenlosen User kollidieren
                    const fcmToken = input.signupData?.fcmToken;
                    if (typeof fcmToken !== "string" || fcmToken.trim() === "") {
                        return {
                            header: "registration_response",
                            statusCode: StatusCodes.FCM_TOKEN_MISSING,
                        }
                    }

                    const deviceKeyHash = verifyDeviceKey(input.signupData, "", input.client.sessionKey);
                    if (!deviceKeyHash) {
                        return {
                            header: "registration_response",
                            statusCode: StatusCodes.UNKNOWN_ERROR,
                        }
                    }

                    const findUsername = await User.findOne({ username: input.signupData.username });

                    if (findUsername !== null) {
                        return {
                            header: "registration_response",
                            statusCode: StatusCodes.USERNAME_TAKEN,
                        }
                    }

                    const findFcmToken = await User.findOne({ fcmToken: input.signupData.fcmToken });

                    if (findFcmToken !== null) {
                        return {
                            header: "registration_response",
                            statusCode: StatusCodes.APP_ALREADY_REGISTERED,
                        }
                    }

                    const now = new Date().toISOString();
                    const userId = generateUserID(input.signupData.fcmToken);

                    await User.create({
                        userId:           userId,
                        username:         input.signupData.username,
                        fcmToken:         input.signupData.fcmToken,
                        deviceKeyHash,
                        createdTimestamp: now,
                    });

                    const createdUser = await User.findOne({ userId });
                    safeLog("Created user:", createdUser.userId);

                    return {
                        header: "registration_response",
                        statusCode: StatusCodes.SUCCESS,
                        body: {
                            userId:            createdUser.userId,
                            username:          createdUser.username,
                            fcmToken:          createdUser.fcmToken,
                            authToken:         generateAuthToken(createdUser.userId, input.jwtSecretKey),
                            createdTimestamp:  createdUser.createdTimestamp,
                        }
                    }
                } catch (error) {
                    console.error("Error during signup process:", error);
                    throw error;
                }
            }),

            authenticating: fromPromise(async ({ input }) => {
                safeLog("Autheticating...");
                const response = (statusCode) => ({
                    header: "auth_response",
                    statusCode,
                    body: { timestamp: Date.now() }
                });

                let payload;
                try {
                    payload = jwt.verify(input.loginData?.authToken, input.jwtSecretKey);
                } catch (err) {
                    if (err.name === "TokenExpiredError") return response(StatusCodes.AUTH_TOKEN_EXPIRED);
                    if (err.name === "JsonWebTokenError") return response(StatusCodes.AUTH_TOKEN_INVALID);
                    throw err;
                }

                const userId = input.loginData?.userId;

                if (payload.userId !== userId) {
                    safeLog("Token passt nicht zu UserID.");
                    return response(StatusCodes.AUTH_TOKEN_INVALID);
                }

                const User = input.userModel;
                const user = await User.findOne({ userId });

                if (user == null) {
                    safeLog("User nicht gefunden.");
                    return response(StatusCodes.AUTH_USER_NOT_FOUND);
                }

                input.client.userId = userId;
                input.client.ready = true;

                await User.updateOne(
                    { userId: userId },
                    { $set: { online: true } }
                );

                return response(StatusCodes.SUCCESS);
            }),
        },
    }
);

module.exports = { authMachine };
