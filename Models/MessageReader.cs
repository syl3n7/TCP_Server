using System;
using System.IO;
using System.Net.WebSockets;
using System.Text;
using System.Threading;

class MessageReader
{
    private readonly WebSocket ws;
    private readonly byte[] buf = new byte[8192];

    public MessageReader(WebSocket ws) { this.ws = ws; }

    public string? Next()
    {
        using var ms = new MemoryStream();
        while (true)
        {
            WebSocketReceiveResult result;
            try
            {
                result = ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None)
                    .ConfigureAwait(false).GetAwaiter().GetResult();
            }
            catch
            {
                return null;
            }
            if (result.MessageType == WebSocketMessageType.Close) return null;
            if (result.Count > 0) ms.Write(buf, 0, result.Count);
            if (result.EndOfMessage) break;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }
}