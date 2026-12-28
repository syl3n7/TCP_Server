using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Security;
using System.Text;
using System.Net.WebSockets;
using MySqlConnector;

static partial class TCPServer
{
    static void SendSystemInfo(WebSocket ws)
    {
        var now = DateTime.UtcNow;
        var proc = Process.GetCurrentProcess();
        long uptimeSec = (long)(DateTime.Now - proc.StartTime).TotalSeconds;
        long memMB = proc.WorkingSet64 / (1024 * 1024);

        var allClients = AllClients();
        var distinctUsers = allClients
            .Select(c => c.Username)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var clientList = allClients.Select(c => new
        {
            username = c.Username,
            ip = c.Ip,
            currentRoom = c.CurrentRoom?.Name ?? "-",
            roomCount = c.RoomNames().Count
        }).ToList();

        var roomList = chatRooms.Values.Select(r => new
        {
            name = r.Name,
            clients = r.Clients.Count
        }).OrderBy(r => r.name).ToList();

        long totalSessions = 0, totalMessages = 0, totalReactions = 0;
        var topConvs = new List<object>();
        var topEmojis = new List<object>();

        try
        {
            using var conn = new MySqlConnection(connectionString);
            conn.Open();

            using (var cmd = new MySqlCommand("SELECT COUNT(*) FROM sessions", conn))
                totalSessions = Convert.ToInt64(cmd.ExecuteScalar());
            using (var cmd = new MySqlCommand("SELECT COUNT(*) FROM messages", conn))
                totalMessages = Convert.ToInt64(cmd.ExecuteScalar());
            using (var cmd = new MySqlCommand("SELECT COUNT(*) FROM reactions", conn))
                totalReactions = Convert.ToInt64(cmd.ExecuteScalar());

            using (var cmd = new MySqlCommand(
                "SELECT conv, COUNT(*) AS c FROM messages GROUP BY conv ORDER BY c DESC LIMIT 15", conn))
            using (var r = cmd.ExecuteReader())
            {
                while (r.Read())
                    topConvs.Add(new { conv = r.GetString("conv"), count = r.GetInt64("c") });
            }

            using (var cmd = new MySqlCommand(
                "SELECT emoji, COUNT(*) AS c FROM reactions GROUP BY emoji ORDER BY c DESC", conn))
            using (var r = cmd.ExecuteReader())
            {
                while (r.Read())
                    topEmojis.Add(new { emoji = r.GetString("emoji"), count = r.GetInt64("c") });
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"SendSystemInfo error: {ex.Message}");
        }

        string portStr = Environment.GetEnvironmentVariable("TCP_PORT") ?? "8443";

        SendJson(ws, new
        {
            t = "sysinfo",
            server = new
            {
                uptimeSeconds = uptimeSec,
                memoryMB = memMB,
                port = portStr,
                synthTestRunning = synthTestRunning
            },
            connections = new
            {
                activeClients = allClients.Count,
                distinctUsers = distinctUsers.Count,
                clients = clientList
            },
            rooms = roomList,
            storage = new
            {
                sessions = totalSessions,
                messages = totalMessages,
                reactions = totalReactions
            },
            topConversations = topConvs,
            topReactions = topEmojis,
            ts = now.ToString("o")
        });
    }
    static void SendHelpMessage(WebSocket ws, bool isAdmin)
    {
        StringBuilder help = new StringBuilder();
        help.AppendLine("Available commands:");
        help.AppendLine("/help - Show this help message");
        help.AppendLine("/logout or /quit - Disconnect from the server");
        help.AppendLine("/create-room [roomName] - Create a new chat room");
        help.AppendLine("/join-room [roomName] - Switch to an existing chat room (leaves the current one)");
        help.AppendLine("/join [roomName] - Join a room and stay in your other rooms");
        help.AppendLine("/leave [roomName] - Leave one room (you keep the others)");
        help.AppendLine("/list-rooms - List all available chat rooms");
        help.AppendLine("/dm [username] [message] - Send a direct message to a user");
        help.AppendLine("/users - List users in your current room");
        help.AppendLine("/who - List everyone who is online");

        if (isAdmin)
        {
            help.AppendLine("\nAdmin commands:");
            help.AppendLine("/kick [username] - Kick a user from the server");
            help.AppendLine("/delete-room [roomName] - Delete a chat room");
            help.AppendLine("/broadcast [message] - Broadcast message to all users");
            help.AppendLine("/system - Show full system dashboard");
            help.AppendLine("/ban [username] [minutes] - Ban a user for a specified number of minutes");
            help.AppendLine("/synth-test [clients] [rooms_csv] [msgs] - Synthetic load test");
            help.AppendLine("  e.g. /synth-test 128 1,2,4,8 5 - 128 clients, 4 phases, 5 msgs each");
        }

        SendSys(ws, help.ToString());
    }
    static void KickUser(string username, WebSocket ws)
    {
        ClientInfo? targetClient = null;

        // Find the user across all rooms
        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                targetClient = room.Clients.FirstOrDefault(c =>
                    c.Username.Equals(username, StringComparison.OrdinalIgnoreCase));
                if (targetClient != null) break;
            }
        }

        if (targetClient == null)
        {
            SendErr(ws, $"User '{username}' not found.");
            return;
        }

        if (username.Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            SendErr(ws, "Cannot kick the admin user.");
            return;
        }

        try
        {
            // Notify the user they are being kicked
            SendErr(targetClient.Ws, "You have been kicked from the server by an administrator.");

            // Force disconnect by closing the client
            targetClient.Client.Close();

            SendSys(ws, $"User '{username}' has been kicked.");
            Console.WriteLine($"User '{username}' has been kicked by admin.");
        }
        catch (Exception ex)
        {
            SendErr(ws, $"Error kicking user: {ex.Message}");
        }
    }
    static void DeleteRoom(string roomName, WebSocket ws)
    {
        if (roomName.Equals("general", StringComparison.OrdinalIgnoreCase))
        {
            SendErr(ws, "Cannot delete the 'general' room.");
            return;
        }

        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room))
            {
                SendErr(ws, $"Room '{roomName}' does not exist.");
                return;
            }

            // Move all users to general room
            ChatRoom generalRoom = chatRooms["general"];
            foreach (var client in room.Clients.ToList())
            {
                // Notify user
                SendSys(client.Ws, $"Room '{roomName}' has been deleted by an administrator. You've been moved to 'general'.");

                // Move client
                room.RemoveClient(client);
                generalRoom.AddClient(client);
                if (client.CurrentRoom == room) client.CurrentRoom = generalRoom;
                SendJson(client.Ws, new Evt { T = "left", Room = room.Name });
                SendJson(client.Ws, new Evt { T = "joined", Room = generalRoom.Name });
            }

            // Remove room
            chatRooms.Remove(roomName.ToLower());
            SendSys(ws, $"Room '{roomName}' deleted successfully and all users moved to 'general'.");
            Console.WriteLine($"Room '{roomName}' deleted by admin");
        }
    }
    static void BroadcastGlobal(string message, WebSocket ws)
    {
        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                foreach (var client in room.Clients.ToList())
                {
                    try
                    {
                        TCPServer.SendSys(client.Ws, $"[ADMIN BROADCAST]: {message}");
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Error broadcasting to {client.Username}: {ex.Message}");
                    }
                }
            }
        }

        SendSys(ws, $"Broadcast sent: {message}");
        Console.WriteLine($"Admin broadcast: {message}");
    }
    static void SendServerStatus(WebSocket ws)
    {
        int totalUsers = 0;
        StringBuilder status = new StringBuilder();
        status.AppendLine("==== SERVER STATUS ====");

        lock (roomsLock)
        {
            status.AppendLine($"Total rooms: {chatRooms.Count}");

            foreach (var room in chatRooms)
            {
                totalUsers += room.Value.Clients.Count;
            }

            status.AppendLine($"Total connected users: {totalUsers}");
            status.AppendLine("\nRoom details:");

            foreach (var room in chatRooms)
            {
                status.AppendLine($"- {room.Key}: {room.Value.Clients.Count} users");
            }
        }

        status.AppendLine("\nServer uptime: " + (DateTime.Now - Process.GetCurrentProcess().StartTime).ToString(@"dd\.hh\:mm\:ss"));
        status.AppendLine("Memory usage: " + (Process.GetCurrentProcess().WorkingSet64 / (1024 * 1024)) + " MB");

        SendSys(ws, status.ToString());
    }
    static void BanUser(string username, int minutes, WebSocket ws)
    {
        if (username.Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            SendErr(ws, "Cannot ban the admin user.");
            return;
        }

        // Add to banned users list
        lock (bannedUsers)
        {
            bannedUsers[username.ToLower()] = DateTime.Now.AddMinutes(minutes);
        }

        // Kick the user if they're online
        KickUser(username, ws);

        SendSys(ws, $"User '{username}' has been banned for {minutes} minutes.");
        Console.WriteLine($"User '{username}' has been banned for {minutes} minutes by admin.");
    }
}