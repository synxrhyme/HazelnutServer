const mongoose = require("mongoose");

const MessageScheme = new mongoose.Schema({
    messageId:               String,
    chatId:                  Number,
    senderId:                String,
    senderName:              String,
    text:                    String,
    serverReceivedTimestamp: String,
    sentTimestamp:           String,

    receivers: [
      {
        userId: String,
        received: { type: Boolean, default: false },
        receivedTimestamp: { type: String, default: null },
      },
    ],
});

// Verlauf je Chat, neueste zuerst (join_response, fetch_history)
MessageScheme.index({ chatId: 1, messageId: -1 });

module.exports = { MessageScheme };