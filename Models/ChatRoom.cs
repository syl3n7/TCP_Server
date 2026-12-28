using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.WebSockets;

class ChatRoom
{
    public string Name { get; private set; }
    private readonly List<ClientInfo> clients = new List<ClientInfo>();
    private readonly object sync = new object();
    public List<ClientInfo> Clients { get { lock (sync) { return clients.ToList(); } } }
    private DateTime roomWindowStart = DateTime.MinValue;
    private int roomCount = 0;

    public ChatRoom(string name) { Name = name; }

    public void AddClient(ClientInfo client)
    {
        lock (sync) { if (!clients.Contains(client)) clients.Add(client); }
        lock (client.Rooms) client.Rooms.Add(Name.ToLower());
    }

    public void RemoveClient(ClientInfo client)
    {
        lock (sync) { clients.Remove(client); }
        lock (client.Rooms) client.Rooms.Remove(Name.ToLower());
    }

    public long? BroadcastMessage(string sender, string message)
    {
        // Only chat content goes to DB; system events (join/leave) are ephemeral
        long? msgId = null;
        if (sender != "Server") msgId = TCPServer.SaveMessage("room:" + Name.ToLower(), sender, message);
        
        var ts = DateTime.UtcNow.ToString("o");
        
        foreach (var client in Clients)
        {
            //skip muted clients
            if (client.MuteBroadcast) continue;
            try
            {
                if (client.Username != sender)
                {
                    bool isSys = sender == "Server";
                    TCPServer.SendJson(client.Ws, new Evt
                    {
                        T = isSys ? "sys" : "msg",
                        Room = Name,
                        From = isSys ? null : sender,
                        Body = message,
                        Ts = ts,
                        Id = msgId
                    });
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error broadcasting to {client.Username}: {ex.Message}");
            }
        }
        return msgId;
    }

    public void BroadcastTyping(string sender)
    {
        foreach (var client in Clients)
        {
            if (client.Username == sender) continue;
            if (client.MuteBroadcast) continue;
            try
            {
                TCPServer.SendJson(client.Ws, new Evt
                {
                    T = "typing",
                    Room = Name,
                    From = sender
                });
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error sending typing to {client.Username}: {ex.Message}");
            }
        }
    }

    public bool TryRoomRateLimit(int max)
    {
        lock (sync)
        {
            var now = DateTime.UtcNow;
            if ((now - roomWindowStart).TotalSeconds > 60) { roomWindowStart = now; roomCount = 0; }
            return ++roomCount <= max;
        }
    }
}