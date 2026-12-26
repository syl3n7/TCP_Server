using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Threading;

static partial class TCPServer
{
    static void HandleSecureClient(object? state)
    {
        var clientState = (SecureClientState)state!;
        TcpClient tcpClient = clientState.Client;
        SslStream? sslStream = null;
        string? username = null;
        bool isAuthenticated = false;
        ClientInfo? clientInfo = null;

        try
        {
            // Create the SSL stream
            tcpClient.SendTimeout = 5000;   // a stalled client must not block broadcasts forever
            sslStream = new SslStream(tcpClient.GetStream(), false);

            // Authenticate as server
            sslStream.AuthenticateAsServer(
                clientState.Certificate,
                clientCertificateRequired: false,
                checkCertificateRevocation: true);

            Console.WriteLine($"Secure connection established with {(tcpClient.Client.RemoteEndPoint?.ToString() ?? "unknown")}");

            // Send welcome message with authentication instructions
            string welcomeMsg = "Welcome to Secure TCP server!\r\nPlease authenticate using:\r\n/login username:password\r\n/register username:password";
            TCPServer.SendResponse(sslStream, welcomeMsg);

            var reader = new MessageReader(sslStream);

            // Authentication loop
            while (!isAuthenticated)
            {
                string? message = reader.Next();
                if (message == null) return; // Client disconnected

                message = TranslateJson(message, out _);
                if (message.Length == 0) continue;

                // Rest of authentication code remains the same but using sslStream instead of stream
                if (message.StartsWith("/login "))
                {
                    string[] parts = message.Substring(7).Trim().Split(':');
                    if (parts.Length == 2)
                    {
                        string user = parts[0];
                        string password = parts[1];

                        // Add this check in authentication
                        lock (bannedUsers)
                        {
                            if (bannedUsers.TryGetValue(user.ToLower(), out DateTime banExpiry))
                            {
                                if (DateTime.Now < banExpiry)
                                {
                                    TimeSpan remaining = banExpiry - DateTime.Now;
                                    string response = $"Your account is banned. Ban expires in {(int)remaining.TotalMinutes} minutes.";
                                    TCPServer.SendResponse(sslStream, response);
                                    return;
                                }
                                else
                                {
                                    // Ban expired, remove from list
                                    bannedUsers.Remove(user.ToLower());
                                }
                            }
                        }

                        if (ValidateUserFromDatabase(user, password))
                        {
                            isAuthenticated = true;
                            username = user;

                            // Add to general room
                            lock (roomsLock)
                            {
                                ChatRoom generalRoom = chatRooms["general"];
                                clientInfo = new ClientInfo(tcpClient, sslStream, username, generalRoom);
                                generalRoom.AddClient(clientInfo);
                            }

                            string response = "Login successful! You have joined the 'general' room. You can now chat.";
                            TCPServer.SendResponse(sslStream, response);
                        }
                        else
                        {
                            string response = "Authentication failed. Try again.";
                            TCPServer.SendResponse(sslStream, response);
                        }
                    }
                }
                else if (message.StartsWith("/register "))
                {
                    string[] parts = message.Substring(10).Trim().Split(':');
                    if (parts.Length == 2)
                    {
                        string user = parts[0];
                        string password = parts[1];

                        if (RegisterUserToDatabase(user, password))
                        {
                            isAuthenticated = true;
                            username = user;

                            // Add to general room
                            lock (roomsLock)
                            {
                                ChatRoom generalRoom = chatRooms["general"];
                                clientInfo = new ClientInfo(tcpClient, sslStream, username, generalRoom);
                                generalRoom.AddClient(clientInfo);
                            }

                            string response = "Registration successful! You have joined the 'general' room. You can now chat.";
                            TCPServer.SendResponse(sslStream, response);
                        }
                        else
                        {
                            string response = "Registration failed. Username may already exist.";
                            TCPServer.SendResponse(sslStream, response);
                        }
                    }
                }
                else
                {
                    string response = "Invalid command. Use '/login username:password' or '/register username:password'";
                    TCPServer.SendResponse(sslStream, response);
                }
            }

            if (clientInfo == null) return; // not reachable: auth loop only exits once authenticated

            // Add to client list only after authentication
            lock (clientLock)
            {
                clients.Add(tcpClient);
            }
            Console.WriteLine($"Client {username} authenticated and joined general room. Total clients: {clients.Count}");

            // Announce new user to the room
            clientInfo.CurrentRoom.BroadcastMessage("Server", $"{username} has joined the room.");
            SendJson(sslStream, new Evt { T = "joined", Room = clientInfo.CurrentRoom.Name });

            // Regular communication after authentication
            while (true)
            {
                string? message = reader.Next();
                if (message == null) break; // Client disconnected

                message = TranslateJson(message, out string? targetRoomName);
                if (message.Length == 0) continue;

                // Which room is this for? JSON chat names one; everything else uses the active room.
                ChatRoom activeRoom = clientInfo.CurrentRoom;
                if (targetRoomName != null)
                {
                    ChatRoom? named;
                    lock (roomsLock) { chatRooms.TryGetValue(targetRoomName.ToLower(), out named); }
                    if (named == null || !clientInfo.RoomNames().Contains(named.Name.ToLower()))
                    {
                        SendJson(sslStream, new Evt { T = "err", Room = targetRoomName, Body = "You are not in that room." });
                        continue;
                    }
                    activeRoom = named;
                }

                Console.WriteLine($"Received from {username} in room '{activeRoom.Name}': {message}");

                if (!PassesRateLimit(clientInfo, activeRoom, sslStream)) continue;

                // Log the message
                LogMessage(clientInfo.Username, activeRoom.Name, message);

                // Check if message is a command
                if (message.StartsWith("/"))
                {
                    string[] commandParts = message.Trim().Split(' ', 2);
                    string command = commandParts[0].ToLower();
                    string parameter = commandParts.Length > 1 ? commandParts[1] : string.Empty;

                    switch (command)
                    {
                        case "/synth-test":
                            if (username != "admin")
                            {
                                SendResponse(sslStream, "Permission denied: Admin access required");
                                break;
                            }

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
                            if (!started) { SendResponse(sslStream, "Synth test already running."); break; }

                            int synthPort = int.TryParse(Environment.GetEnvironmentVariable("TCP_PORT"), out int sp) ? sp : 8443;
                            SendResponse(sslStream,
                                $"Starting synth test: {cfg.TotalClients} clients, phases=[{string.Join(",", cfg.PhaseRoomCounts)}], {cfg.MessagesPerPhase} msg/phase");

                            SslStream adminCapture = sslStream;
                            var cfgCapture = cfg;
                            new Thread(() =>
                            {
                                try { RunSynthTest(adminCapture, "127.0.0.1", synthPort, cfgCapture); }
                                catch (Exception ex) { Console.WriteLine($"[synth] fatal: {ex}"); }
                                finally { lock (synthTestLock) synthTestRunning = false; }
                            })
                            { IsBackground = true, Name = "synth-test" }.Start();
                            break;
                        case "/help":
                            SendHelpMessage(sslStream, username == "admin");
                            break;

                        case "/quit":
                        case "/logout":
                            string logoutResponse = "Logging out. Goodbye!";
                            TCPServer.SendResponse(sslStream, logoutResponse);
                            return; // This will exit the method and trigger the finally block

                        case "/create-room":
                            if (!string.IsNullOrWhiteSpace(parameter))
                                CreateRoom(parameter, clientInfo, sslStream);
                            else
                                SendResponse(sslStream, "Usage: /create-room roomName");
                            break;

                        case "/join-room":
                            if (!string.IsNullOrWhiteSpace(parameter))
                                JoinRoom(parameter, clientInfo, sslStream);
                            else
                                SendResponse(sslStream, "Usage: /join-room roomName");
                            break;

                        case "/join":
                            if (!string.IsNullOrWhiteSpace(parameter))
                                JoinRoomAdditive(parameter.Trim(), clientInfo, sslStream);
                            else
                                SendResponse(sslStream, "Usage: /join roomName");
                            break;

                        case "/leave":
                            if (!string.IsNullOrWhiteSpace(parameter))
                                LeaveRoom(parameter.Trim(), clientInfo, sslStream);
                            else
                                SendResponse(sslStream, "Usage: /leave roomName");
                            break;

                        case "/list-rooms":
                            ListRooms(sslStream);
                            break;

                        case "/dm":
                            if (string.IsNullOrWhiteSpace(parameter))
                            {
                                SendResponse(sslStream, "Usage: /dm username message");
                                break;
                            }

                            string[] dmParts = parameter.Split(' ', 2);
                            if (dmParts.Length < 2 || string.IsNullOrWhiteSpace(dmParts[0]) || string.IsNullOrWhiteSpace(dmParts[1]))
                            {
                                SendResponse(sslStream, "Usage: /dm username message");
                                break;
                            }

                            SendDirectMessage(dmParts[0], dmParts[1], clientInfo, sslStream);
                            break;

                        case "/users":
                            ListUsers(sslStream, username == "admin");
                            break;

                        // Admin-only commands
                        case "/kick":
                            if (username != "admin")
                            {
                                SendResponse(sslStream, "Permission denied: Admin access required");
                                break;
                            }

                            if (string.IsNullOrWhiteSpace(parameter))
                            {
                                SendResponse(sslStream, "Usage: /kick username");
                                break;
                            }

                            KickUser(parameter, sslStream);
                            break;

                        case "/delete-room":
                            if (username != "admin")
                            {
                                SendResponse(sslStream, "Permission denied: Admin access required");
                                break;
                            }

                            if (string.IsNullOrWhiteSpace(parameter))
                            {
                                SendResponse(sslStream, "Usage: /delete-room roomName");
                                break;
                            }

                            DeleteRoom(parameter, sslStream);
                            break;

                        case "/broadcast":
                            if (username != "admin")
                            {
                                SendResponse(sslStream, "Permission denied: Admin access required");
                                break;
                            }

                            if (string.IsNullOrWhiteSpace(parameter))
                            {
                                SendResponse(sslStream, "Usage: /broadcast message");
                                break;
                            }

                            BroadcastGlobal(parameter, sslStream);
                            break;

                        case "/server-status":
                            if (username != "admin")
                            {
                                SendResponse(sslStream, "Permission denied: Admin access required");
                                break;
                            }

                            SendServerStatus(sslStream);
                            break;

                        case "/ban":
                            if (username != "admin")
                            {
                                SendResponse(sslStream, "Permission denied: Admin access required");
                                break;
                            }

                            string[] banParams = parameter.Split(' ', 2);
                            if (banParams.Length < 2)
                            {
                                SendResponse(sslStream, "Usage: /ban username minutes");
                                break;
                            }

                            string banUser = banParams[0];
                            if (!int.TryParse(banParams[1], out int minutes) || minutes <= 0)
                            {
                                SendResponse(sslStream, "Ban duration must be a positive number of minutes");
                                break;
                            }

                            BanUser(banUser, minutes, sslStream);
                            break;

                        default:
                            SendResponse(sslStream, "Unknown command. Type /help for available commands.");
                            break;
                    }
                }
                else
                {
                    // Broadcast the message to everyone in the room
                    activeRoom.BroadcastMessage(clientInfo.Username, message);

                    // Echo back to sender with room prefix
                    string echoResponse = $"[{activeRoom.Name}] You: {message}";
                    TCPServer.SendResponse(sslStream, echoResponse);
                    TCPServer.SendJson(sslStream, new Evt
                    {
                        T = "msg",
                        Room = activeRoom.Name,
                        From = clientInfo.Username,
                        Body = message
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
            // Remove from room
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

            // Remove from client list
            lock (clientLock)
            {
                clients.Remove(tcpClient);
            }
            Console.WriteLine($"Client {username ?? "unknown"} disconnected. Total clients: {clients.Count}");
            sslStream?.Dispose();
            tcpClient.Close();
        }
    }
}