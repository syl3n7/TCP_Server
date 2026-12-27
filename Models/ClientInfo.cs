using System.Collections.Generic;
using System.Net.Security;
using System.Net.WebSockets;
using System.Net.Sockets;

class ClientInfo
{
    public TcpClient Client { get; set; }
    public WebSocket Ws { get; set; }
    public string Username { get; set; }
    public ChatRoom CurrentRoom { get; set; }
    public System.DateTime LastMessageTime { get; set; } = System.DateTime.MinValue;
    public int MessageCount { get; set; } = 0;
    public Dictionary<string, (System.DateTime start, int count)> RoomRate { get; } = new();
    public HashSet<string> Rooms { get; } = new();
    public List<string> RoomNames() { lock (Rooms) { return Rooms.ToList(); } }
    public string Ip { get; set; }
    public volatile bool MuteBroadcast;
    public DateTime LastTypingTime { get; set; } = DateTime.MinValue;
    public string? SessionToken { get; set; }

    public ClientInfo(TcpClient client, WebSocket ws, string username, ChatRoom room, string ip)
    {
        Client = client;
        Ws = ws;
        Username = username;
        CurrentRoom = room;
        Ip = ip;
    }
}