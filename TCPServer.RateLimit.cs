using System;
using System.Net.Security;
using System.Net.WebSockets;

static partial class TCPServer
{
    const int LIMIT_CLIENT = 60, LIMIT_CLIENT_ROOM = 20, LIMIT_ROOM = 300;

    // Tells the client how long until the 60 s window that started at windowStart resets
    static void SendSlow(WebSocket ws, DateTime windowStart, DateTime now) =>
        SendJson(ws, new { t = "slow", retry = Math.Max(1, (int)Math.Ceiling(60 - (now - windowStart).TotalSeconds)) });

    static bool PassesRateLimit(ClientInfo ci, ChatRoom room, WebSocket ws)
    {
        if (synthTestRunning && ci.Username.StartsWith("synth_")) return true;
        var now = DateTime.UtcNow;
        if ((now - ci.LastMessageTime).TotalSeconds > 60) { ci.LastMessageTime = now; ci.MessageCount = 0; }
        if (++ci.MessageCount > LIMIT_CLIENT) { SendSlow(ws, ci.LastMessageTime, now); return false; }
        ci.RoomRate.TryGetValue(room.Name, out var rr);
        if ((now - rr.start).TotalSeconds > 60) rr = (now, 0);
        rr.count++;
        ci.RoomRate[room.Name] = rr;
        if (rr.count > LIMIT_CLIENT_ROOM) { SendSlow(ws, rr.start, now); return false; }
        if (!room.TryRoomRateLimit(LIMIT_ROOM)) { SendSlow(ws, now.AddSeconds(-50), now); return false; } // busy room: retry shortly
        return true;
    }
}