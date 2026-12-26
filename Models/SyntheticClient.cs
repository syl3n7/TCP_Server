using System;
using System.Net.Security;
using System.Net.Sockets;
using System.Threading;

// ---------------------------------------------------------------------------
// Synthetic client used by the /synth-test command. Opens a real TLS
// connection to this same server, authenticates, and counts chat messages.
// ---------------------------------------------------------------------------
class SyntheticClient
{
    public string Name { get; }
    public TcpClient Tcp = null!;
    public SslStream Ssl = null!;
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
            Tcp = new TcpClient();
            Tcp.Connect(host, port);

            Ssl = new SslStream(Tcp.GetStream(), false,
                (sender, cert, chain, errors) => true); // accept self-signed
            Ssl.AuthenticateAsClient(host);

            Reader = new MessageReader(Ssl);
            Connected = true;
            running = true;
            readerThread = new Thread(ReadLoop)
            {
                IsBackground = true,
                Name = $"synth_{Name}_rd"
            };
            readerThread.Start();

            // Send /register right after handshake. The server processes the
            // welcome and this command in whatever order they arrive; TLS is
            // full-duplex so no ordering issue.
            TCPServer.SendJson(Ssl, new { t = "register", user = Name, pass = password });

            // Wait for the reader thread to observe the auth reply.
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
                    if (msg.StartsWith("Registration successful") ||
                        msg.StartsWith("Login successful"))
                    {
                        AuthComplete = true;
                        continue; // not a chat message
                    }
                    if (msg.StartsWith("Registration failed"))
                    {
                        Errors++;
                        // fallback to login (handy if the same run ID collides)
                        SendJson(new { t = "login", user = Name, pass = password });
                        continue;
                    }
                    continue; // welcome lines etc.
                }

                // Only count real chat lines: "[room] user: msg" or "[room] You: msg"
                if (msg.StartsWith("[") &&
                    !msg.Contains("] Server:") &&
                    msg.Contains(": "))
                {
                    Interlocked.Increment(ref ReceivedCount);
                }
            }
        }
        catch (Exception) { /* stream closed on shutdown */ }
        Connected = false;
    }

    public void Send(string msg)
    {
        if (!Connected) return;
        try
        {
            TCPServer.SendResponse(Ssl, msg);
        }
        catch
        {
            Errors++;
            Connected = false;
        }
    }

    public void SendJson(object obj)
    {
        if (!Connected) return;
        try { TCPServer.SendJson(Ssl, obj); }
        catch { Errors++; Connected = false; }
    }

    public void SendChat(string msg)
    {
        if (!Connected) return;
        SendJson(new { t = "msg", body = msg });   // ← was Send(msg)
        Interlocked.Increment(ref SentChatCount);
    }

    public void Close()
    {
        running = false;
        try { Ssl?.Close(); } catch { }
        try { Tcp?.Close(); } catch { }
        try { readerThread?.Join(2000); } catch { }
    }
}