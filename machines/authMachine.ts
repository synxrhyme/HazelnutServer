import jwt from "jsonwebtoken";
import { createMachine, assign, fromPromise } from "xstate";
import { aesGcmEncrypt, verifyDeviceKey } from "../util/CryptUtils";
import { safeLog } from "../util/ServerControl";
import { StatusCodes, type StatusCode } from "../schemes/StatusCodes";
import { validPushKey } from "../util/OtherUtil";
import { generateAuthToken, generateUserID } from "../util/TokenGeneration";
import type { AuthRequest, LoginData, RefreshData, ServerResponse, SignupData } from "../schemes/Protocol";
import type { Client, EncryptedEvent, Models, UserModel } from "../types";

type AuthInput = Models & {
    client: Client;
    identifier?: string;
    jwtSecretKey: string;
};

type AuthContext = AuthInput & {
    signupData: SignupData | null;
    loginData: LoginData | null;
    tokenRefreshData: RefreshData | null;
};

// Was die drei Abläufe unten gemeinsam brauchen
type StepInput = { client: Client; jwtSecretKey: string; userModel: UserModel };

async function sendEncrypted(client: Client, payload: ServerResponse) {
    const enc = await aesGcmEncrypt(client.sessionKey, JSON.stringify(payload));
    client.send(JSON.stringify({ type: "enc", iv: enc.iv, data: enc.data, tag: enc.tag }));
}

type ResponseEvent = { event: { output: ServerResponse } };

const isSuccess = ({ event }: ResponseEvent) => event.output?.statusCode === StatusCodes.SUCCESS;
const sendOutput = ({ event, context }: ResponseEvent & { context: AuthContext }) => {
    safeLog("Auth response:", event.output?.header, event.output?.statusCode);
    sendEncrypted(context.client, event.output)
        .catch((err) => console.error("Auth-Antwort konnte nicht gesendet werden:", err));
};

export const authMachine = createMachine(
    {
        id: 'auth',
        initial: 'idle',

        types: {} as {
            context: AuthContext;
            events: EncryptedEvent<AuthRequest>;
            input: AuthInput;
        },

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
                                loginData: ({ event }) => event.parsed?.body as LoginData
                            })
                        },
                        {
                            guard: ({ event }) => event.parsed?.header === "refresh_request",
                            target: "tokenRefresh",
                            actions: assign({
                                tokenRefreshData: ({ event }) => event.parsed?.body as RefreshData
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
                                signupData: ({ event }) => event.parsed?.body as SignupData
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
                    src: fromPromise<ServerResponse, StepInput & { tokenRefreshData: RefreshData }>(async ({ input }) => {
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
                        if (!deviceKeyHash || deviceKeyHash !== user.deviceKeyHash) {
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
            signup: fromPromise<ServerResponse, StepInput & { signupData: SignupData }>(async ({ input }) => {
                try {
                    safeLog("Processing signup...");
                    const User = input.userModel;

                    // Ohne Einwilligung wird kein FCM-Token gespeichert, auch wenn eines mitkommt. Alte Clients kennen die Flag nicht und schicken immer eines.
                    const wantsPush = input.signupData?.notifications !== false;
                    const fcmToken = wantsPush ? input.signupData?.fcmToken : null;
                    if (wantsPush && (typeof fcmToken !== "string" || fcmToken.trim() === "")) {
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

                    const findFcmToken = wantsPush ? await User.findOne({ fcmToken }) : null;

                    if (findFcmToken !== null) {
                        return {
                            header: "registration_response",
                            statusCode: StatusCodes.APP_ALREADY_REGISTERED,
                        }
                    }

                    const now = new Date().toISOString();
                    const userId = generateUserID();

                    await User.create({
                        userId:           userId,
                        username:         input.signupData.username,
                        fcmToken,
                        pushKey: wantsPush ? validPushKey(input.signupData.pushKey) : null,
                        deviceKeyHash,
                        createdTimestamp: now,
                    });

                    const createdUser = (await User.findOne({ userId }))!;
                    safeLog("Created user:", createdUser.userId);

                    return {
                        header: "registration_response",
                        statusCode: StatusCodes.SUCCESS,
                        body: {
                            userId:            createdUser.userId,
                            username:          createdUser.username,
                            fcmToken:          createdUser.fcmToken,
                            pushKeySaved:      createdUser.pushKey != null,
                            authToken:         generateAuthToken(createdUser.userId, input.jwtSecretKey),
                            createdTimestamp:  createdUser.createdTimestamp,
                        }
                    }
                } catch (error) {
                    console.error("Error during signup process:", error);
                    throw error;
                }
            }),

            authenticating: fromPromise<ServerResponse, StepInput & { loginData: LoginData }>(async ({ input }) => {
                safeLog("Autheticating...");
                const response = (statusCode: StatusCode) => ({
                    header: "auth_response",
                    statusCode,
                    body: { timestamp: Date.now() }
                });

                let payload;
                try {
                    payload = jwt.verify(input.loginData?.authToken, input.jwtSecretKey) as jwt.JwtPayload;
                } catch (error) {
                    const err = error as Error;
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
