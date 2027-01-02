using System;
using System.IO;
using System.Net.WebSockets;
using System.Text;
using System.Threading;

class MessageReader
{
    private const int MaxMessageBytes = 16 * 1024;
    private const double Burst = 40, PerSecond = 10;

    private readonly WebSocket ws;
    private readonly bool limitFlood;
    private readonly byte[] buf = new byte[8192];
    private const int CooldownSeconds = 10;
    private const int AbuseLimit = 500; // dropped messages in one cooldown: a bot, not a person
    private readonly Action<int>? onSlowDown;
    private DateTime mutedUntil;
    private int dropped;
    private double tokens = Burst;
    private DateTime lastRefill = DateTime.UtcNow;

    public MessageReader(WebSocket ws, bool limitFlood = false, Action<int>? onSlowDown = null)
    {
        this.ws = ws;
        this.limitFlood = limitFlood;
        this.onSlowDown = onSlowDown;
    }

    // Returns null when the connection is gone, including when we drop an abusive client
    public string? Next()
    {
        while (true)
        {
            var message = Read();
            if (message == null || !limitFlood) return message;
            if (DateTime.UtcNow >= mutedUntil)
            {
                if (TakeToken()) return message;
                // Too fast: stay connected, ignore input for a while and say so once
                mutedUntil = DateTime.UtcNow.AddSeconds(CooldownSeconds);
                dropped = 0;
                onSlowDown?.Invoke(CooldownSeconds);
            }
            if (++dropped > AbuseLimit) return Drop(WebSocketCloseStatus.PolicyViolation, "flood");
        }
    }

    private string? Read()
    {
        using var ms = new MemoryStream();
        int emptyFrames = 0;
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
            if (ms.Length + result.Count > MaxMessageBytes)
                return Drop(WebSocketCloseStatus.MessageTooBig, "message too big");
            if (result.Count > 0) ms.Write(buf, 0, result.Count);
            else if (!result.EndOfMessage && ++emptyFrames > 16)
                return Drop(WebSocketCloseStatus.PolicyViolation, "flood");
            if (result.EndOfMessage) break;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    // Token bucket over every incoming message, including ones the app later ignores
    private bool TakeToken()
    {
        var now = DateTime.UtcNow;
        tokens = Math.Min(Burst, tokens + (now - lastRefill).TotalSeconds * PerSecond);
        lastRefill = now;
        if (tokens < 1) return false;
        tokens--;
        return true;
    }

    private string? Drop(WebSocketCloseStatus status, string reason)
    {
        Console.WriteLine($"Dropping client: {reason}");
        try { ws.CloseOutputAsync(status, reason, CancellationToken.None).GetAwaiter().GetResult(); }
        catch { }
        return null;
    }
}
