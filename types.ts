import type { InferSchemaType, Model, HydratedDocument } from "mongoose";
import type { WebSocket } from "ws";
import type { ChatScheme } from "./schemes/ChatScheme";
import type { MessageScheme } from "./schemes/MessageScheme";
import type { UserScheme } from "./schemes/UserScheme";
import type { AppRequest, AuthRequest, KeyConfirmation, KeyExchange } from "./schemes/Protocol";

// ---------- Datenbank (Felder kommen aus den Schemas) ----------
// Mongoose hält jedes Feld für möglicherweise leer. Wir füllen beim Anlegen alle, nur Push darf fehlen.
type Filled<T> = { [Field in keyof T]-?: NonNullable<T[Field]> };
type PushFields = { fcmToken: string | null; pushKey: string | null };

export type User    = Omit<Filled<InferSchemaType<typeof UserScheme>>, keyof PushFields> & PushFields;
export type Chat    = Filled<InferSchemaType<typeof ChatScheme>>;
export type Message = Filled<InferSchemaType<typeof MessageScheme>>;

export type UserModel    = Model<User>;
export type ChatModel    = Model<Chat>;
export type MessageModel = Model<Message>;
export type UserDocument = HydratedDocument<User>;

export type Models = { userModel: UserModel; messageModel: MessageModel; chatModel: ChatModel };

// ---------- Verbindung ----------
// WebSocket mit unseren Zusatzfeldern
export type Client = WebSocket & {
    sessionKey: Buffer;    // erst nach dem Schlüsselaustausch gesetzt; vorher werfen die Krypto-Funktionen
    userId?: string;       // ab dem Login
    ready?: boolean;       // ab dem Login, bekommt Broadcasts
    seenIvs?: Set<string>;
};

// Nur was wir vom WebSocketServer brauchen
export type ClientList = { clients: Set<Client> };

// ---------- Events der Zustandsautomaten ----------
export type KeyExchangeEvent  = { type: "WS_MESSAGE_MLKEM_KEY"; parsed: KeyExchange };
export type ConfirmEvent      = { type: "WS_MESSAGE_CONFIRM"; parsed: KeyConfirmation };
export type EncryptedEvent<T> = { type: "WS_MESSAGE_ENCRYPTED"; parsed: T };

export type ConnectionEvent = KeyExchangeEvent | ConfirmEvent | EncryptedEvent<AuthRequest | AppRequest>;
