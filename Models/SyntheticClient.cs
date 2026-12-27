using System;
using System.Net.WebSockets;
using System.Threading;

class SyntheticClient
{
    public string Name { get; }
    public ClientWebSocket Ws = null!;
    public MessageReader Reader = null!;
    public int ReceivedCount;
    public int SentChatCount;
    public volatile bool Connected;
    public int Errors;
    public volatile bool AuthComplete;

    private volatile bool running;
    private Thread readerThread = null!;
    private readonly string password;

    public SyntheticClient(string name, string password)
    {
        Name = name;
        this.password = password;
    }

    public bool ConnectAndAuth(string host, int port)
    {
        try
        {
            Ws = new ClientWebSocket();
            // Accept self-signed cert — same behavior as the old SslStream callback.
            Ws.Options.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            Ws.ConnectAsync(new Uri($"wss://{host}:{port}/ws"), CancellationToken.None)
              .ConfigureAwait(false).GetAwaiter().GetResult();

            Reader = new MessageReader(Ws);
            Connected = true;
            running = true;
            readerThread = new Thread(ReadLoop) { IsBackground = true, Name = $"synth_{Name}_rd" };
            readerThread.Start();

            TCPServer.SendJson(Ws, new { t = "register", user = Name, pass = password });

            var deadline = DateTime.UtcNow.AddSeconds(3);
            while (!AuthComplete && DateTime.UtcNow < deadline)
                Thread.Sleep(25);

            return AuthComplete;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[synth] {Name} connect failed: {ex.Message}");
            Errors++;
            Connected = false;
            return false;
        }
    }

    private void ReadLoop()
    {
        try
        {
            while (running)
            {
                var msg = Reader.Next();
                if (msg == null) break;

                if (!AuthComplete)
                {
                    if (msg.StartsWith("{\"t\":\"ok\""))
                    {
                        AuthComplete = true;
                        continue;
                    }
                    if (msg.StartsWith("{\"t\":\"err\""))
                    {
                        Errors++;
                        SendJson(new { t = "login", user = Name, pass = password });
                        continue;
                    }
                    continue;
                }

                if (msg.StartsWith("{\"t\":\"msg\""))      // chat only (sys/joined/presence/typing are not counted)
                {
                    Interlocked.Increment(ref ReceivedCount);
                }
            }
        }
        catch (Exception) { }
        Connected = false;
    }

    public void Send(string msg)
    {
        if (!Connected) return;
        try { TCPServer.SendJson(Ws, new { t = "msg", body = msg }); }   // commands travel in the JSON envelope
        catch { Errors++; Connected = false; }
    }

    public void SendJson(object obj)
    {
        if (!Connected) return;
        try { TCPServer.SendJson(Ws, obj); }
        catch { Errors++; Connected = false; }
    }

    public void SendChat(string msg)
    {
        if (!Connected) return;
        SendJson(new { t = "msg", body = msg });
        Interlocked.Increment(ref SentChatCount);
    }

    public void Close()
    {
        running = false;
        try { Ws?.Abort(); } catch { }
        try { readerThread?.Join(2000); } catch { }
    }
}