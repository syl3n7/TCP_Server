using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Security;
using System.Text;
using System.Net.WebSockets;

static partial class TCPServer
{
    static void CreateRoom(string roomName, ClientInfo clientInfo, WebSocket ws)
    {
        if (string.IsNullOrWhiteSpace(roomName) || roomName.Contains(" "))
        {
            SendSys(ws, "Room name cannot be empty or contain spaces.");
            return;
        }

        lock (roomsLock)
        {
            if (chatRooms.ContainsKey(roomName.ToLower()))
            {
                SendSys(ws, $"Room '{roomName}' already exists.");
                return;
            }

            chatRooms[roomName.ToLower()] = new ChatRoom(roomName);
            SendSys(ws, $"Room '{roomName}' created successfully.");
            Console.WriteLine($"Room '{roomName}' created by {clientInfo.Username}");
        }
    }
    static void JoinRoom(string roomName, ClientInfo clientInfo, WebSocket ws)
    {
        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? targetRoom))
            {
                SendSys(ws, $"Room '{roomName}' does not exist.");
                return;
            }

            if (clientInfo.CurrentRoom != null)
            {
                // Announce departure from current room
                clientInfo.CurrentRoom.BroadcastMessage("Server", $"{clientInfo.Username} has left the room.");
                clientInfo.CurrentRoom.RemoveClient(clientInfo);
                SendJson(ws, new Evt { T = "left", Room = clientInfo.CurrentRoom.Name });
            }

            // Add to new room
            targetRoom.AddClient(clientInfo);
            clientInfo.CurrentRoom = targetRoom;

            SendSys(ws, $"You have joined the room '{roomName}'.");
            SendJson(ws, new Evt { T = "joined", Room = targetRoom.Name });
            targetRoom.BroadcastMessage("Server", $"{clientInfo.Username} has joined the room.");
        }
    }
    static void JoinRoomAdditive(string roomName, ClientInfo ci, WebSocket ws)
    {
        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room))
            {
                SendSys(ws, $"Room '{roomName}' does not exist.");
                return;
            }

            bool already = ci.RoomNames().Contains(room.Name.ToLower());
            room.AddClient(ci);
            ci.CurrentRoom = room;

            SendJson(ws, new Evt { T = "joined", Room = room.Name });
            if (!already)
            {
                SendSys(ws, $"You have joined the room '{room.Name}'.");
                room.BroadcastMessage("Server", $"{ci.Username} has joined the room.");
            }
        }
    }
    static void LeaveRoom(string roomName, ClientInfo ci, WebSocket ws)
    {
        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room) ||
                !ci.RoomNames().Contains(room.Name.ToLower()))
            {
                SendSys(ws, $"You are not in room '{roomName}'.");
                return;
            }

            if (ci.RoomNames().Count <= 1)
            {
                SendSys(ws, "You can't leave your only room.");
                return;
            }

            room.RemoveClient(ci);
            room.BroadcastMessage("Server", $"{ci.Username} has left the room.");

            if (ci.CurrentRoom == room)   // active room gone -> fall back to one you are still in
                ci.CurrentRoom = chatRooms[ci.RoomNames().First()];

            SendJson(ws, new Evt { T = "left", Room = room.Name });
            SendSys(ws, $"You have left the room '{room.Name}'.");
        }
    }
    static void ListRooms(WebSocket ws)
    {
        StringBuilder roomList = new StringBuilder();
        roomList.AppendLine("Available rooms:");

        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                roomList.AppendLine($"- {room.Name} ({room.Clients.Count} users)");
            }
        }

        SendSys(ws, roomList.ToString());
    }
    static void ListUsers(WebSocket ws, bool isAdmin)
    {
        StringBuilder userList = new StringBuilder();

        if (isAdmin)
        {
            userList.AppendLine("All connected users (admin view):");

            lock (roomsLock)
            {
                foreach (var room in chatRooms.Values)
                {
                    userList.AppendLine($"\nRoom: {room.Name}");
                    foreach (var client in room.Clients)
                    {
                        userList.AppendLine($"- {client.Username} ({client.Ip})");
                    }
                }
            }
        }
        else
        {
            // For regular users, just show users in their current room
            ClientInfo? clientInfo = null;

            lock (clientLock)
            {
                foreach (var room in chatRooms.Values)
                {
                    clientInfo = room.Clients.FirstOrDefault(c => c.Ws == ws);
                    if (clientInfo != null) break;
                }
            }

            if (clientInfo != null && clientInfo.CurrentRoom != null)
            {
                userList.AppendLine($"Users in room '{clientInfo.CurrentRoom.Name}':");
                foreach (var client in clientInfo.CurrentRoom.Clients)
                {
                    userList.AppendLine($"- {client.Username}");
                }
            }
            else
            {
                userList.AppendLine("Error: Could not determine your current room.");
            }
        }

        SendSys(ws, userList.ToString());
    }
    // ---- who is online (every authenticated client is in at least one room) ----
    static List<ClientInfo> AllClients()
    {
        lock (roomsLock) { return chatRooms.Values.SelectMany(r => r.Clients).Distinct().ToList(); }
    }

    static bool IsHiddenSynth(string user) => synthTestRunning && user.StartsWith("synth_");

    static string DmConvKey(string a, string b)
    {
        string x = a.ToLowerInvariant(), y = b.ToLowerInvariant();
        return string.Compare(x, y, StringComparison.Ordinal) <= 0 ? $"dm:{x}|{y}" : $"dm:{y}|{x}";
    }

    static string[] OnlineUsers() =>
        AllClients().Select(c => c.Username).Where(u => !IsHiddenSynth(u))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(u => u, StringComparer.OrdinalIgnoreCase)
                    .ToArray();

    internal static void SendOnline(WebSocket ws) =>
    SendJson(ws, new { t = "online", users = OnlineUsers() });

    static readonly object presenceLock = new object();
    static readonly HashSet<string> presenceOnline = new(StringComparer.OrdinalIgnoreCase);

    // Tell everyone else that a user came or went. Several sessions of one user count as one.
    // presenceOnline tracks whether peers have been told "user is online" — one source of truth
    // for both directions, so concurrent connect/disconnect can't miss or duplicate a broadcast.
    static void BroadcastPresence(string user, bool online)
    {
        if (IsHiddenSynth(user)) return;
        lock (presenceLock)
        {
            if (online)
            {
                if (!presenceOnline.Add(user)) return;   // already announced online, nothing to do
            }
            else
            {
                // Only announce offline if no other session remains AND we'd previously announced online.
                if (AllClients().Any(c => c.Username.Equals(user, StringComparison.OrdinalIgnoreCase))) return;
                if (!presenceOnline.Remove(user)) return;   // wasn't announced (or already handled)
            }

            foreach (var c in AllClients())
            {
                if (c.MuteBroadcast || c.Username.Equals(user, StringComparison.OrdinalIgnoreCase)) continue;
                try { SendJson(c.Ws, new { t = "presence", user, online }); } catch { }
            }
        }
    }

    static bool CanAccessConv(string conv, ClientInfo ci)
    {
        if (conv.StartsWith("room:", StringComparison.OrdinalIgnoreCase))
            return ci.RoomNames().Contains(conv[5..].ToLowerInvariant());
        if (conv.StartsWith("dm:", StringComparison.OrdinalIgnoreCase))
        {
            var parts = conv[3..].Split('|');
            return parts.Length == 2 &&
                   parts.Contains(ci.Username.ToLowerInvariant(), StringComparer.OrdinalIgnoreCase);
        }
        return false;
    }

    static void SendHistory(WebSocket ws, string conv, ClientInfo ci)
    {
        if (!CanAccessConv(conv, ci))
        {
            SendErr(ws, "not allowed");
            return;
        }
        var messages = LoadMessages(conv, 50);
        SendJson(ws, new { t = "history", conv, messages });
    }

    // One "dm" event, delivered to EVERY session of the recipient AND echoed to the sender.
    // The browser works out which tab it belongs to: peer = (from is me) ? to : from.
    static void SendDirectMessage(string targetUsername, string message, ClientInfo sender, WebSocket ws)
    {
        if (targetUsername.Equals(sender.Username, StringComparison.OrdinalIgnoreCase))
        {
            SendJson(ws, new Evt { T = "err", To = targetUsername, Body = "You can't send a DM to yourself." });
            return;
        }

        var recipients = AllClients()
            .Where(c => c.Username.Equals(targetUsername, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (recipients.Count == 0)
        {
            SendJson(ws, new Evt { T = "err", To = targetUsername, Body = $"{targetUsername} is not online." });
            return;
        }

        string conv = DmConvKey(sender.Username, recipients[0].Username);
        long? msgId = SaveMessage(conv, sender.Username, message);

        var evt = new Evt
        {
            T = "dm",
            From = sender.Username,
            To = recipients[0].Username,
            Body = message,
            Ts = DateTime.UtcNow.ToString("o"),
            Id = msgId
        };
        try
        {
            foreach (var r in recipients) SendJson(r.Ws, evt);
            SendJson(ws, evt);
        }
        catch (Exception ex)
        {
            SendJson(ws, new Evt { T = "err", To = recipients[0].Username, Body = $"Failed to deliver: {ex.Message}" });
        }
    }
    static bool IsAllowedEmoji(string emoji) =>
    emoji == "\U0001F44D"            // 👍
    || emoji == "\u2764\uFE0F"        // ❤️
    || emoji == "\U0001F602"          // 😂
    || emoji == "\U0001F62E"          // 😮
    || emoji == "\U0001F622"          // 😢
    || emoji == "\U0001F389";         // 🎉

    static void BroadcastReaction(string conv, long messageId, string username, string emoji, bool added)
    {
        var evt = new { t = "reaction", id = messageId, from = username, emoji, added };
        if (conv.StartsWith("room:", StringComparison.OrdinalIgnoreCase))
        {
            string roomName = conv[5..];
            ChatRoom? room;
            lock (roomsLock) { chatRooms.TryGetValue(roomName.ToLower(), out room); }
            if (room == null) return;
            foreach (var client in room.Clients)
            {
                if (client.MuteBroadcast) continue;
                try { SendJson(client.Ws, evt); } catch { }
            }
        }
        else if (conv.StartsWith("dm:", StringComparison.OrdinalIgnoreCase))
        {
            var peers = conv[3..].Split('|');
            foreach (var c in AllClients())
            {
                if (c.MuteBroadcast) continue;
                if (peers.Contains(c.Username, StringComparer.OrdinalIgnoreCase))
                {
                    try { SendJson(c.Ws, evt); } catch { }
                }
            }
        }
    }
}