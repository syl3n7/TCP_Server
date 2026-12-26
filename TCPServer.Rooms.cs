using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Security;
using System.Text;

static partial class TCPServer
{
    static void CreateRoom(string roomName, ClientInfo clientInfo, SslStream stream)
    {
        if (string.IsNullOrWhiteSpace(roomName) || roomName.Contains(" "))
        {
            SendResponse(stream, "Room name cannot be empty or contain spaces.");
            return;
        }

        lock (roomsLock)
        {
            if (chatRooms.ContainsKey(roomName.ToLower()))
            {
                SendResponse(stream, $"Room '{roomName}' already exists.");
                return;
            }

            chatRooms[roomName.ToLower()] = new ChatRoom(roomName);
            SendResponse(stream, $"Room '{roomName}' created successfully.");
            Console.WriteLine($"Room '{roomName}' created by {clientInfo.Username}");
        }
    }
    static void JoinRoom(string roomName, ClientInfo clientInfo, SslStream stream)
    {
        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? targetRoom))
            {
                SendResponse(stream, $"Room '{roomName}' does not exist.");
                return;
            }

            if (clientInfo.CurrentRoom != null)
            {
                // Announce departure from current room
                clientInfo.CurrentRoom.BroadcastMessage("Server", $"{clientInfo.Username} has left the room.");
                clientInfo.CurrentRoom.RemoveClient(clientInfo);
                SendJson(stream, new Evt { T = "left", Room = clientInfo.CurrentRoom.Name });
            }

            // Add to new room
            targetRoom.AddClient(clientInfo);
            clientInfo.CurrentRoom = targetRoom;

            SendResponse(stream, $"You have joined the room '{roomName}'.");
            SendJson(stream, new Evt { T = "joined", Room = targetRoom.Name });
            targetRoom.BroadcastMessage("Server", $"{clientInfo.Username} has joined the room.");
        }
    }
    static void JoinRoomAdditive(string roomName, ClientInfo ci, SslStream stream)
    {
        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room))
            {
                SendResponse(stream, $"Room '{roomName}' does not exist.");
                return;
            }

            bool already = ci.RoomNames().Contains(room.Name.ToLower());
            room.AddClient(ci);
            ci.CurrentRoom = room;

            SendJson(stream, new Evt { T = "joined", Room = room.Name });
            if (!already)
            {
                SendResponse(stream, $"You have joined the room '{room.Name}'.");
                room.BroadcastMessage("Server", $"{ci.Username} has joined the room.");
            }
        }
    }
    static void LeaveRoom(string roomName, ClientInfo ci, SslStream stream)
    {
        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room) ||
                !ci.RoomNames().Contains(room.Name.ToLower()))
            {
                SendResponse(stream, $"You are not in room '{roomName}'.");
                return;
            }

            if (ci.RoomNames().Count <= 1)
            {
                SendResponse(stream, "You can't leave your only room.");
                return;
            }

            room.RemoveClient(ci);
            room.BroadcastMessage("Server", $"{ci.Username} has left the room.");

            if (ci.CurrentRoom == room)   // active room gone -> fall back to one you are still in
                ci.CurrentRoom = chatRooms[ci.RoomNames().First()];

            SendJson(stream, new Evt { T = "left", Room = room.Name });
            SendResponse(stream, $"You have left the room '{room.Name}'.");
        }
    }
    static void ListRooms(SslStream stream)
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

        SendResponse(stream, roomList.ToString());
    }
    static void ListUsers(SslStream stream, bool isAdmin)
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
                        userList.AppendLine($"- {client.Username} ({(client.Client.Client.RemoteEndPoint?.ToString() ?? "unknown")})");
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
                    clientInfo = room.Clients.FirstOrDefault(c => c.Stream == stream);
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

        SendResponse(stream, userList.ToString());
    }
    static void SendDirectMessage(string targetUsername, string message, ClientInfo sender, SslStream stream)
    {
        ClientInfo? recipient = null;

        // Find the recipient across all rooms
        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                recipient = room.Clients.FirstOrDefault(c => c.Username.Equals(targetUsername, StringComparison.OrdinalIgnoreCase));
                if (recipient != null) break;
            }
        }

        if (recipient == null)
        {
            SendResponse(stream, $"User '{targetUsername}' not found or not connected.");
            return;
        }

        // Send message to recipient
        try
        {
            TCPServer.SendResponse(recipient.Stream, $"[DM from {sender.Username}]: {message}");

            // Confirmation to sender
            SendResponse(stream, $"[DM to {targetUsername}]: {message}");
            Console.WriteLine($"DM from {sender.Username} to {targetUsername}");
        }
        catch (Exception ex)
        {
            SendResponse(stream, $"Failed to send message to {targetUsername}: {ex.Message}");
        }
    }
}