using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Security;
using System.Text;

static partial class TCPServer
{
    static void SendHelpMessage(SslStream stream, bool isAdmin)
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

        if (isAdmin)
        {
            help.AppendLine("\nAdmin commands:");
            help.AppendLine("/kick [username] - Kick a user from the server");
            help.AppendLine("/delete-room [roomName] - Delete a chat room");
            help.AppendLine("/broadcast [message] - Broadcast message to all users");
            help.AppendLine("/server-status - Show server statistics");
            help.AppendLine("/ban [username] [minutes] - Ban a user for a specified number of minutes");
            help.AppendLine("/synth-test [clients] [rooms_csv] [msgs] - Synthetic load test");
            help.AppendLine("  e.g. /synth-test 128 1,2,4,8 5 - 128 clients, 4 phases, 5 msgs each");
        }

        SendResponse(stream, help.ToString());
    }
    static void KickUser(string username, SslStream stream)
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
            SendResponse(stream, $"User '{username}' not found.");
            return;
        }

        if (username.Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            SendResponse(stream, "Cannot kick the admin user.");
            return;
        }

        try
        {
            // Notify the user they are being kicked
            SendResponse(targetClient.Stream, "You have been kicked from the server by an administrator.");

            // Force disconnect by closing the client
            targetClient.Client.Close();

            SendResponse(stream, $"User '{username}' has been kicked.");
            Console.WriteLine($"User '{username}' has been kicked by admin.");
        }
        catch (Exception ex)
        {
            SendResponse(stream, $"Error kicking user: {ex.Message}");
        }
    }
    static void DeleteRoom(string roomName, SslStream stream)
    {
        if (roomName.Equals("general", StringComparison.OrdinalIgnoreCase))
        {
            SendResponse(stream, "Cannot delete the 'general' room.");
            return;
        }

        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room))
            {
                SendResponse(stream, $"Room '{roomName}' does not exist.");
                return;
            }

            // Move all users to general room
            ChatRoom generalRoom = chatRooms["general"];
            foreach (var client in room.Clients.ToList())
            {
                // Notify user
                SendResponse(client.Stream, $"Room '{roomName}' has been deleted by an administrator. You've been moved to 'general'.");

                // Move client
                room.RemoveClient(client);
                generalRoom.AddClient(client);
                if (client.CurrentRoom == room) client.CurrentRoom = generalRoom;
                SendJson(client.Stream, new Evt { T = "left", Room = room.Name });
                SendJson(client.Stream, new Evt { T = "joined", Room = generalRoom.Name });
            }

            // Remove room
            chatRooms.Remove(roomName.ToLower());
            SendResponse(stream, $"Room '{roomName}' deleted successfully and all users moved to 'general'.");
            Console.WriteLine($"Room '{roomName}' deleted by admin");
        }
    }
    static void BroadcastGlobal(string message, SslStream stream)
    {
        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                foreach (var client in room.Clients.ToList())
                {
                    try
                    {
                        TCPServer.SendResponse(client.Stream, $"[ADMIN BROADCAST]: {message}");
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Error broadcasting to {client.Username}: {ex.Message}");
                    }
                }
            }
        }

        SendResponse(stream, $"Broadcast sent: {message}");
        Console.WriteLine($"Admin broadcast: {message}");
    }
    static void SendServerStatus(SslStream stream)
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

        SendResponse(stream, status.ToString());
    }
    static void BanUser(string username, int minutes, SslStream stream)
    {
        if (username.Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            SendResponse(stream, "Cannot ban the admin user.");
            return;
        }

        // Add to banned users list
        lock (bannedUsers)
        {
            bannedUsers[username.ToLower()] = DateTime.Now.AddMinutes(minutes);
        }

        // Kick the user if they're online
        KickUser(username, stream);

        SendResponse(stream, $"User '{username}' has been banned for {minutes} minutes.");
        Console.WriteLine($"User '{username}' has been banned for {minutes} minutes by admin.");
    }
}