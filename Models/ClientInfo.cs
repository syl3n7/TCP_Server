using System.Collections.Generic;
using System.Net.Security;
using System.Net.Sockets;

class ClientInfo
{
    public TcpClient Client { get; set; }
    public SslStream Stream { get; set; }
    public string Username { get; set; }
    public ChatRoom CurrentRoom { get; set; }
    public System.DateTime LastMessageTime { get; set; } = System.DateTime.MinValue;
    public int MessageCount { get; set; } = 0;
    public Dictionary<string, (System.DateTime start, int count)> RoomRate { get; } = new();
    public HashSet<string> Rooms { get; } = new();
    public List<string> RoomNames() { lock (Rooms) { return Rooms.ToList(); } }

    public ClientInfo(TcpClient client, SslStream stream, string username, ChatRoom room)
    {
        Client = client;
        Stream = stream;
        Username = username;
        CurrentRoom = room;
    }
}