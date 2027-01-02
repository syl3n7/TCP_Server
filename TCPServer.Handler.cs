using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

static partial class TCPServer
{
    static void HandleSecureClient(object? state)
    {
        var clientState = (SecureClientState)state!;
        TcpClient tcpClient = clientState.Client;
        SslStream? sslStream = null;
        WebSocket? ws = null;
        string? username = null;
        bool isAuthenticated = false;
        ClientInfo? clientInfo = null;
        Timer? authDeadline = null;
        string? countedIp = null;
        string clientIp = "unknown";

        try
        {
            tcpClient.SendTimeout = 5000;
            // Hard deadline covering TLS, HTTP headers and login; trickling bytes does not extend it
            if (tcpClient.Client.RemoteEndPoint is IPEndPoint peer && !IPAddress.IsLoopback(peer.Address))
                authDeadline = new Timer(_ => tcpClient.Close(), null, AuthTimeout, Timeout.InfiniteTimeSpan);
            sslStream = new SslStream(tcpClient.GetStream(), false);
            sslStream.AuthenticateAsServer(
                clientState.Certificate,
                clientCertificateRequired: false,
                checkCertificateRevocation: true);

            // ---- HTTP layer ----
            var req = ReadHttpRequest(sslStream);
            if (req == null)
            {
                Console.WriteLine("Client sent no valid HTTP request");
                return;
            }

            // Client IP: only trust X-Forwarded-For (Caddy overwrites it; X-Real-IP passes through from the client)
            bool throttled = true;
            if (req.Headers.TryGetValue("x-forwarded-for", out var xff) && !string.IsNullOrWhiteSpace(xff))
                clientIp = xff.Split(',')[^1].Trim();
            else if (tcpClient.Client.RemoteEndPoint is IPEndPoint ep)
            {
                clientIp = ep.Address.ToString();
                throttled = !IPAddress.IsLoopback(ep.Address); // local synth test
            }

            if (throttled)
            {
                if (!TryAddIpConnection(clientIp))
                {
                    Console.WriteLine($"Connection limit reached for {clientIp}");
                    return;
                }
                countedIp = clientIp;
            }

            if (req.Method == "GET" && (req.Path == "/" || req.Path == "/index.html"))
            {
                ServeStaticFile(sslStream, req.Path);
                return;
            }

            if (req.Method == "GET" && req.Path == "/setup-status")
            {
                WriteHttpResponse(sslStream, 200, "application/json",
                    Encoding.UTF8.GetBytes(SetupRequired() ? "{\"required\":true}" : "{\"required\":false}"));
                return;
            }

            if (req.Method == "GET" && req.Path == "/healthz")
            {
                WriteHttpResponse(sslStream, 200, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("ok\n"));
                return;
            }

            if (req.Method == "GET" && req.Path == "/ws"
                && req.Headers.TryGetValue("upgrade", out var upgrade)
                && upgrade.Equals("websocket", StringComparison.OrdinalIgnoreCase)
                && req.Headers.TryGetValue("sec-websocket-key", out var wsKey))
            {
                if (!OriginAllowed(req.Headers))
                {
                    Console.WriteLine($"WS rejected (foreign origin) from {clientIp}");
                    WriteHttpResponse(sslStream, 403, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Forbidden\n"));
                    return;
                }
                Console.WriteLine($"WS connect from {clientIp}");
                WriteSwitchingProtocols(sslStream, ComputeAccept(wsKey));
                ws = WebSocket.CreateFromStream(
                    sslStream,
                    isServer: true,
                    subProtocol: null,
                    keepAliveInterval: TimeSpan.FromSeconds(30));
            }
            else if (req.Method == "GET")
            {
                ServeStaticFile(sslStream, req.Path);
                return;
            }
            else
            {
                WriteHttpResponse(sslStream, 404, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Not found\n"));
                return;
            }

            // ---- WebSocket application layer (same protocol as before) ----
            var reader = new MessageReader(ws, limitFlood: throttled,
                onSlowDown: secs => SendJson(ws, new { t = "slow", retry = secs }));

            // Authentication loop
            while (!isAuthenticated)
            {
                string? message = reader.Next();
                if (message == null) return;

                message = TranslateJson(message, out _);
                if (message.Length == 0) continue;

                if (message.StartsWith("/login "))
                {
                    string[] parts = message.Substring(7).Trim().Split(':');
                    if (parts.Length == 2)
                    {
                        string user = parts[0];
                        string password = parts[1];

                        lock (bannedUsers)
                        {
                            if (bannedUsers.TryGetValue(user.ToLower(), out DateTime banExpiry))
                            {
                                if (DateTime.Now < banExpiry)
                                {
                                    TimeSpan remaining = banExpiry - DateTime.Now;
                                    SendErr(ws, "banned");
                                    return;
                                }
                                else
                                {
                                    bannedUsers.Remove(user.ToLower());
                                }
                            }
                        }

                        var wait = throttled ? authThrottle.Begin(clientIp, user) : TimeSpan.Zero;
                        if (wait > TimeSpan.Zero)
                        {
                            SendErr(ws, ThrottleMessage(wait));
                        }
                        else if (ValidateUserFromDatabase(user, password))
                        {
                            authThrottle.Succeeded(clientIp, user);
                            isAuthenticated = true;
                            username = user;

                            var session = CreateSession(username);
                            lock (roomsLock)
                            {
                                ChatRoom generalRoom = chatRooms["general"];
                                clientInfo = new ClientInfo(tcpClient, ws, username, generalRoom, clientIp);
                                clientInfo.SessionToken = session.Token;
                                generalRoom.AddClient(clientInfo);
                            }

                            SendJson(ws, new Evt
                            {
                                T = "ok",
                                Body = "login",
                                Admin = IsAdmin(username),
                                User = username,
                                Token = session.Token,
                                Ts = DateTime.UtcNow.ToString("o")
                            });
                        }
                        else
                        {
                            SendErr(ws, "Authentication failed");
                        }
                    }
                }
                else if (message.StartsWith("/register ") || message.StartsWith("/setup "))
                {
                    bool isSetup = message.StartsWith("/setup ");
                    string[] parts = message.Substring(message.IndexOf(' ') + 1).Trim().Split(':');
                    if (parts.Length == (isSetup ? 3 : 2))
                    {
                        string user = parts[^2];
                        string password = parts[^1];

                        var problem = UsernameProblem(user) ?? PasswordProblem(password);
                        if (problem != null)
                        {
                            SendErr(ws, problem);
                            continue;
                        }

                        // Register and setup are limited per IP only
                        var wait = throttled ? authThrottle.Begin(clientIp, null) : TimeSpan.Zero;
                        if (wait > TimeSpan.Zero)
                        {
                            SendErr(ws, ThrottleMessage(wait));
                        }
                        else if (!isSetup && SetupRequired())
                        {
                            SendErr(ws, "Registration is closed until server setup is done");
                        }
                        else if (isSetup ? CreateFirstAdmin(parts[0], user, password)
                                         : RegisterUserToDatabase(user, password))
                        {
                            authThrottle.Succeeded(clientIp, null);
                            isAuthenticated = true;
                            username = user;

                            var session = CreateSession(username);
                            lock (roomsLock)
                            {
                                ChatRoom generalRoom = chatRooms["general"];
                                clientInfo = new ClientInfo(tcpClient, ws, username, generalRoom, clientIp);
                                clientInfo.SessionToken = session.Token;
                                generalRoom.AddClient(clientInfo);
                            }

                            SendJson(ws, new Evt
                            {
                                T = "ok",
                                Body = "register",
                                Admin = IsAdmin(username),
                                User = username,
                                Token = session.Token,
                                Ts = DateTime.UtcNow.ToString("o")
                            });
                        }
                        else
                        {
                            SendErr(ws, isSetup ? "Setup failed: wrong token or username taken" : "Registration failed: username may already exist");
                        }
                    }
                }
                else if (message.StartsWith("/resume "))
                {
                    string token = message.Substring(8).Trim();
                    var sess = GetSession(token);
                    bool isBanned = false;
                    if (sess != null)
                        lock (bannedUsers)
                            isBanned = bannedUsers.TryGetValue(sess.Username.ToLower(), out DateTime until) && until > DateTime.Now;
                    if (isBanned)
                    {
                        SendErr(ws, "banned");
                    }
                    else if (sess != null)
                    {
                        TouchSession(token);
                        isAuthenticated = true;
                        username = sess.Username;

                        lock (roomsLock)
                        {
                            ChatRoom generalRoom = chatRooms["general"];
                            clientInfo = new ClientInfo(tcpClient, ws, username, generalRoom, clientIp);
                            clientInfo.SessionToken = token;
                            generalRoom.AddClient(clientInfo);
                        }

                        SendJson(ws, new Evt
                        {
                            T = "ok",
                            Body = "resume",
                            Admin = IsAdmin(username),
                            User = username,
                            Ts = DateTime.UtcNow.ToString("o")
                        });
                    }
                    else
                    {
                        SendJson(ws, new Evt { T = "err", Body = "invalid_token" });
                    }
                }
                else
                {
                    SendErr(ws, "not authenticated");
                }
            }

            if (clientInfo == null) return;
            authDeadline?.Dispose(); // logged in: no more deadline

            lock (clientLock) { clients.Add(tcpClient); }
            Console.WriteLine($"Client {username} authenticated and joined general room. Total clients: {clients.Count}");

            clientInfo.CurrentRoom.BroadcastMessage("Server", $"{username} has joined the room.");
            SendJson(ws, new Evt { T = "joined", Room = clientInfo.CurrentRoom.Name, Ts = DateTime.UtcNow.ToString("o") });
            SendOnline(ws);
            BroadcastPresence(clientInfo.Username, true);

            // Main message loop
            while (true)
            {
                string? message = reader.Next();
                if (message == null) break;

                message = TranslateJson(message, out string? targetRoomName);
                if (message.Length == 0) continue;

                ChatRoom activeRoom = clientInfo.CurrentRoom;
                if (targetRoomName != null)
                {
                    ChatRoom? named;
                    lock (roomsLock) { chatRooms.TryGetValue(targetRoomName.ToLower(), out named); }
                    if (named == null || !clientInfo.RoomNames().Contains(named.Name.ToLower()))
                    {
                        SendJson(ws, new Evt { T = "err", Room = targetRoomName, Body = "You are not in that room." });
                        continue;
                    }
                    activeRoom = named;
                }

                // Fast-path typing indicator: no rate limit, no log, no console spam
                if (message == "/typing")
                {
                    if ((DateTime.UtcNow - clientInfo.LastTypingTime).TotalMilliseconds < 500) continue;
                    clientInfo.LastTypingTime = DateTime.UtcNow;
                    activeRoom.BroadcastTyping(clientInfo.Username);
                    continue;
                }

                // Never log message text or command arguments: metadata only
                Console.WriteLine(message.StartsWith("/")
                    ? $"Command {message.Split((char[]?)null, 2)[0]} from {username}"
                    : $"Message from {username} in room '{activeRoom.Name}'");

                if (!PassesRateLimit(clientInfo, activeRoom, ws)) continue;

                if (message.Length > 2000) { SendErr(ws, "Message too long (max 2000 characters)"); continue; }

                if (message.StartsWith("/"))
                {
                    string[] commandParts = message.Trim().Split(' ', 2);
                    string command = commandParts[0].ToLower();
                    string parameter = commandParts.Length > 1 ? commandParts[1] : string.Empty;

                    switch (command)
                    {
                        case "/synth-test":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            var cfg = new SynthConfig();
                            {
                                var args = parameter.Length > 0
                                    ? parameter.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                                    : Array.Empty<string>();
                                if (args.Length >= 1 && int.TryParse(args[0], out int n) && n > 0 && n <= 500)
                                    cfg.TotalClients = n;
                                if (args.Length >= 2)
                                {
                                    var counts = new List<int>();
                                    foreach (var p in args[1].Split(','))
                                        if (int.TryParse(p, out int rc) && rc > 0) counts.Add(rc);
                                    if (counts.Count > 0) cfg.PhaseRoomCounts = counts.ToArray();
                                }
                                if (args.Length >= 3 && int.TryParse(args[2], out int mp) && mp > 0 && mp <= 100)
                                    cfg.MessagesPerPhase = mp;
                            }
                            bool started = false;
                            lock (synthTestLock)
                            {
                                if (!synthTestRunning) { synthTestRunning = true; started = true; }
                            }
                            if (!started) { SendSys(ws, "Synth test already running."); break; }
                            int synthPort = int.TryParse(Environment.GetEnvironmentVariable("TCP_PORT"), out int sp) ? sp : 8443;
                            SendSys(ws, $"Starting synth test: {cfg.TotalClients} clients, phases=[{string.Join(",", cfg.PhaseRoomCounts)}], {cfg.MessagesPerPhase} msg/phase");

                            clientInfo.MuteBroadcast = true;              // ← keep admin's UI quiet during test
                            WebSocket adminCapture = ws;
                            var cfgCapture = cfg;
                            var adminCiCapture = clientInfo;
                            new Thread(() =>
                            {
                                try { RunSynthTest(adminCapture, "127.0.0.1", synthPort, cfgCapture); }
                                catch (Exception ex) { Console.WriteLine($"[synth] fatal: {ex}"); }
                                finally
                                {
                                    adminCiCapture.MuteBroadcast = false;    // ← restore
                                    lock (synthTestLock) synthTestRunning = false;
                                }
                            })
                            { IsBackground = true, Name = "synth-test" }.Start();
                            break;

                        case "/help": SendHelpMessage(ws, IsAdmin(username)); break;

                        case "/quit":
                        case "/logout":
                            DeleteSession(clientInfo.SessionToken);
                            SendJson(ws, new Evt { T = "ok", Body = "logout", Ts = DateTime.UtcNow.ToString("o") });
                            return;

                        case "/create-room":
                            if (!string.IsNullOrWhiteSpace(parameter)) CreateRoom(parameter, clientInfo, ws);
                            else SendSys(ws, "Usage: /create-room roomName");
                            break;

                        case "/join-room":
                            if (!string.IsNullOrWhiteSpace(parameter)) JoinRoom(parameter, clientInfo, ws);
                            else SendSys(ws, "Usage: /join-room roomName");
                            break;

                        case "/join":
                            if (!string.IsNullOrWhiteSpace(parameter)) JoinRoomAdditive(parameter.Trim(), clientInfo, ws);
                            else SendSys(ws, "Usage: /join roomName");
                            break;

                        case "/leave":
                            if (!string.IsNullOrWhiteSpace(parameter)) LeaveRoom(parameter.Trim(), clientInfo, ws);
                            else SendSys(ws, "Usage: /leave roomName");
                            break;

                        case "/list-rooms": ListRooms(ws); break;

                        case "/history":
                            if (!string.IsNullOrWhiteSpace(parameter)) SendHistory(ws, parameter.Trim(), clientInfo);
                            else SendSys(ws, "Usage: /history <conv>");
                            break;

                        case "/system":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            SendSystemInfo(ws);
                            break;

                        case "/dm":
                            if (string.IsNullOrWhiteSpace(parameter)) { SendSys(ws, "Usage: /dm username message"); break; }
                            string[] dmParts = parameter.Split(' ', 2);
                            if (dmParts.Length < 2 || string.IsNullOrWhiteSpace(dmParts[0]) || string.IsNullOrWhiteSpace(dmParts[1]))
                            { SendSys(ws, "Usage: /dm username message"); break; }
                            SendDirectMessage(dmParts[0], dmParts[1], clientInfo, ws);
                            break;

                        case "/react":
                            {
                                var parts = parameter.Split('|');
                                if (parts.Length != 2) { SendSys(ws, "Invalid reaction"); break; }
                                if (!long.TryParse(parts[0], out long mid)) { SendSys(ws, "Invalid message id"); break; }
                                string emoji = parts[1];
                                if (!IsAllowedEmoji(emoji)) { SendSys(ws, "Unsupported emoji"); break; }

                                string? conv = GetMessageConv(mid);
                                if (conv == null) { SendSys(ws, "Message not found"); break; }
                                if (!CanAccessConv(conv, clientInfo)) { SendErr(ws, "not allowed"); break; }

                                bool? added = ToggleReaction(mid, clientInfo.Username, emoji);
                                if (added == null) { SendSys(ws, "Reaction failed"); break; }

                                BroadcastReaction(conv, mid, clientInfo.Username, emoji, added.Value);
                                break;
                            }

                        case "/password":
                            {
                                var pwParts = parameter.Split('|');
                                if (pwParts.Length != 2)
                                {
                                    SendJson(ws, new { t = "password_err", body = "Invalid password request." });
                                    break;
                                }

                                string oldPw, newPw;
                                try
                                {
                                    oldPw = Encoding.UTF8.GetString(Convert.FromBase64String(pwParts[0]));
                                    newPw = Encoding.UTF8.GetString(Convert.FromBase64String(pwParts[1]));
                                }
                                catch (FormatException)
                                {
                                    SendJson(ws, new { t = "password_err", body = "Invalid encoding." });
                                    break;
                                }

                                if (oldPw.Length == 0 || newPw.Length == 0)
                                {
                                    SendJson(ws, new { t = "password_err", body = "All fields required." });
                                    break;
                                }
                                var pwProblem = PasswordProblem(newPw);
                                if (pwProblem != null)
                                {
                                    SendJson(ws, new { t = "password_err", body = pwProblem });
                                    break;
                                }
                                if (newPw == oldPw)
                                {
                                    SendJson(ws, new { t = "password_err", body = "New password must differ from current." });
                                    break;
                                }

                                var pwWait = throttled ? authThrottle.Begin(clientIp, clientInfo.Username) : TimeSpan.Zero;
                                if (pwWait > TimeSpan.Zero)
                                {
                                    SendJson(ws, new { t = "password_err", body = ThrottleMessage(pwWait) });
                                }
                                else if (UpdatePassword(clientInfo.Username, oldPw, newPw))
                                {
                                    authThrottle.Succeeded(clientIp, clientInfo.Username);
                                    DeleteAllSessionsForUser(clientInfo.Username, clientInfo.SessionToken);
                                    SendJson(ws, new { t = "password_ok" });
                                }
                                else
                                {
                                    SendJson(ws, new { t = "password_err", body = "Current password is incorrect." });
                                }
                                break;
                            }

                        case "/users": ListUsers(ws, IsAdmin(username)); break;

                        case "/who": SendOnline(ws); break;

                        case "/kick":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            if (string.IsNullOrWhiteSpace(parameter)) { SendSys(ws, "Usage: /kick username"); break; }
                            KickUser(parameter, ws);
                            break;

                        case "/delete-room":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            if (string.IsNullOrWhiteSpace(parameter)) { SendSys(ws, "Usage: /delete-room roomName"); break; }
                            DeleteRoom(parameter, ws);
                            break;

                        case "/broadcast":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            if (string.IsNullOrWhiteSpace(parameter)) { SendSys(ws, "Usage: /broadcast message"); break; }
                            BroadcastGlobal(parameter, ws);
                            break;

                        case "/server-status":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            SendServerStatus(ws);
                            break;

                        case "/ban":
                            if (!IsAdmin(username)) { SendSys(ws, "Permission denied: Admin access required"); break; }
                            string[] banParams = parameter.Split(' ', 2);
                            if (banParams.Length < 2) { SendSys(ws, "Usage: /ban username minutes"); break; }
                            if (!int.TryParse(banParams[1], out int minutes) || minutes <= 0)
                            { SendSys(ws, "Ban duration must be a positive number of minutes"); break; }
                            BanUser(banParams[0], minutes, ws);
                            break;

                        default: SendSys(ws, "Unknown command. Type /help for available commands."); break;
                    }
                }
                else
                {
                    long? msgId = activeRoom.BroadcastMessage(clientInfo.Username, message);
                    SendJson(ws, new Evt
                    {
                        T = "msg",
                        Room = activeRoom.Name,
                        From = clientInfo.Username,
                        Body = message,
                        Ts = DateTime.UtcNow.ToString("o"),
                        Id = msgId
                    });
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error in secure connection: {ex.Message}");
        }
        finally
        {
            authDeadline?.Dispose();
            if (countedIp != null) RemoveIpConnection(countedIp);
            if (clientInfo != null)
            {
                lock (roomsLock)
                {
                    foreach (var roomName in clientInfo.RoomNames())
                    {
                        if (chatRooms.TryGetValue(roomName, out ChatRoom? room))
                        {
                            room.RemoveClient(clientInfo);
                            room.BroadcastMessage("Server", $"{username} has left the room.");
                        }
                    }
                }
            }

            if (clientInfo != null) BroadcastPresence(clientInfo.Username, false);
            TouchSession(clientInfo?.SessionToken); // idle time counts from disconnect
            lock (clientLock) { clients.Remove(tcpClient); }
            // Only log disconnects for real WebSocket clients (not health-check GETs)
            if (ws != null)
            {
                Console.WriteLine($"Client {username ?? "unknown"} ({clientIp}) disconnected. Total clients: {clients.Count}");
            }
            try { ws?.Dispose(); } catch { }
            try { sslStream?.Dispose(); } catch { }
            try { tcpClient.Close(); } catch { }
        }
    }

    // ---- HTTP helpers ----

    record HttpRequest(string Method, string Path, Dictionary<string, string> Headers);

    static HttpRequest? ReadHttpRequest(Stream stream)
    {
        var buf = new List<byte>(512);
        int b;
        while ((b = stream.ReadByte()) >= 0)
        {
            buf.Add((byte)b);
            int n = buf.Count;
            if (n >= 4 &&
                buf[n - 4] == '\r' && buf[n - 3] == '\n' &&
                buf[n - 2] == '\r' && buf[n - 1] == '\n')
                break;
            if (n > 16384) return null;
        }
        if (buf.Count < 4) return null;

        string text = Encoding.ASCII.GetString(buf.ToArray());
        string[] lines = text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0) return null;
        string[] reqParts = lines[0].Split(' ');
        if (reqParts.Length < 2) return null;

        string method = reqParts[0];
        string rawPath = reqParts[1];
        int q = rawPath.IndexOf('?');
        string path = q >= 0 ? rawPath[..q] : rawPath;

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon > 0) headers[lines[i][..colon].Trim()] = lines[i][(colon + 1)..].Trim();
        }
        return new HttpRequest(method, path, headers);
    }

    // Blocks other websites from opening sockets in a visitor's browser.
    // Browsers always send Origin; non-browser clients (synth test) may omit it.
    static bool OriginAllowed(Dictionary<string, string> headers)
    {
        if (!headers.TryGetValue("origin", out var origin)) return true;
        // Caddy may rewrite Host for HTTPS upstreams, so prefer X-Forwarded-Host
        if (!headers.TryGetValue("x-forwarded-host", out var host) && !headers.TryGetValue("host", out host))
            return false;
        return Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            && uri.Authority.Equals(host, StringComparison.OrdinalIgnoreCase);
    }

    static string ComputeAccept(string key)
    {
        const string guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        using var sha1 = SHA1.Create();
        byte[] hash = sha1.ComputeHash(Encoding.ASCII.GetBytes(key + guid));
        return Convert.ToBase64String(hash);
    }

    static void WriteSwitchingProtocols(Stream stream, string accept)
    {
        string resp =
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Accept: {accept}\r\n" +
            "\r\n";
        byte[] bytes = Encoding.ASCII.GetBytes(resp);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }

    static void ServeStaticFile(Stream stream, string path)
    {
        string fileName = path == "/" ? "index.html" : path.TrimStart('/');

        // Reject path traversal and subdirs — everything served lives in APP_DIR, flat
        if (fileName.Length == 0 || fileName.Contains('/') || fileName.Contains('\\') || fileName.Contains(".."))
        {
            WriteHttpResponse(stream, 404, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Not found\n"));
            return;
        }

        string fullPath = Path.Combine("www", fileName);

        if (!File.Exists(fullPath))
        {
            WriteHttpResponse(stream, 404, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("Not found\n"));
            return;
        }

        string contentType = Path.GetExtension(fileName).ToLowerInvariant() switch
        {
            ".html" => "text/html; charset=utf-8",
            ".css" => "text/css; charset=utf-8",
            ".js" => "application/javascript; charset=utf-8",
            ".svg" => "image/svg+xml",
            ".png" => "image/png",
            ".ico" => "image/x-icon",
            _ => "application/octet-stream",
        };

        byte[] body = File.ReadAllBytes(fullPath);
        WriteHttpResponse(stream, 200, contentType, body);
    }

    static void WriteHttpResponse(Stream stream, int status, string contentType, byte[] body)
    {
        string reason = status switch
        {
            200 => "OK",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "OK"
        };
        string headers =
            $"HTTP/1.1 {status} {reason}\r\n" +
            $"Content-Type: {contentType}\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Cache-Control: no-cache\r\n" +
            // Only our own files may run or load; injected inline script is refused by the browser
            "Content-Security-Policy: default-src 'self'; img-src 'self' data:; object-src 'none'; " +
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n" +
            "X-Content-Type-Options: nosniff\r\n" +
            "Referrer-Policy: no-referrer\r\n" +
            "Connection: close\r\n" +
            "\r\n";
        byte[] hb = Encoding.ASCII.GetBytes(headers);
        stream.Write(hb, 0, hb.Length);
        stream.Write(body, 0, body.Length);
        stream.Flush();
    }
}