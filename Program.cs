using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Security.Cryptography;
using System.Collections.Generic;
using MySqlConnector;
using System;
using System.IO;
using System.Text.Json;
using System.Diagnostics;
using System.Linq;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

class TCPServer
{
    private static List<TcpClient> clients = new List<TcpClient>();
    private static readonly object clientLock = new object();
    private static string connectionString = "";
    private static readonly string configPath = "db_config.json";
    private static Dictionary<string, ChatRoom> chatRooms = new Dictionary<string, ChatRoom>();
    private static readonly object roomsLock = new object();
    private static Dictionary<string, DateTime> bannedUsers = new Dictionary<string, DateTime>();
    private static readonly object synthTestLock = new object();
    private static bool synthTestRunning = false;
    private static int synthRunCounter = 0;
    const int LIMIT_CLIENT = 60, LIMIT_CLIENT_ROOM = 20, LIMIT_ROOM = 300;

    static void RunSynthTest(SslStream adminStream, string host, int port, SynthConfig cfg)
    {
        int runId = Interlocked.Increment(ref synthRunCounter);
        string runTag = $"{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}_{runId}";
        var clients = new SyntheticClient[cfg.TotalClients];
        var sw = Stopwatch.StartNew();
        var sb = new StringBuilder();

        sb.AppendLine("=== SYNTH TEST ===");
        sb.AppendLine($"run={runTag} target={host}:{port}");
        sb.AppendLine($"clients={cfg.TotalClients} phases=[{string.Join(",", cfg.PhaseRoomCounts)}] msgs_per_phase={cfg.MessagesPerPhase}");

        try
        {
            // ---------- connect all clients in parallel ----------
            var connSw = Stopwatch.StartNew();
            Parallel.For(0, cfg.TotalClients, i =>
            {
                var c = new SyntheticClient($"synth_{runTag}_{i:D3}", "synthpass");
                if (c.ConnectAndAuth(host, port)) clients[i] = c;
            });
            connSw.Stop();

            int connected = 0;
            foreach (var c in clients) if (c?.Connected == true) connected++;
            sb.AppendLine($"connect+auth: {connected}/{cfg.TotalClients} in {connSw.Elapsed.TotalSeconds:F2}s");

            Thread.Sleep(400); // let "has joined" broadcasts settle

            // ---------- run each phase ----------
            for (int phaseIdx = 0; phaseIdx < cfg.PhaseRoomCounts.Length; phaseIdx++)
            {
                int roomCount = Math.Min(cfg.PhaseRoomCounts[phaseIdx], cfg.TotalClients);
                bool isGeneral = (phaseIdx == 0 && roomCount == 1);
                int perRoom = cfg.TotalClients / roomCount;
                int remainder = cfg.TotalClients % roomCount;

                var phaseSw = Stopwatch.StartNew();
                int beforeRecv = SnapshotRecv(clients);
                int beforeSent = SnapshotSent(clients);

                if (!isGeneral)
                {
                    string[] roomNames = new string[roomCount];
                    for (int r = 0; r < roomCount; r++)
                        roomNames[r] = $"synth_p{phaseIdx}_r{r}_{runTag}";

                    // create all rooms IN PARALLEL (one client per room)
                    Parallel.For(0, roomCount, r =>
                    {
                        int creatorIdx = RoomStartIndex(r, perRoom, remainder);
                        if (creatorIdx < cfg.TotalClients && clients[creatorIdx]?.Connected == true)
                            clients[creatorIdx].Send($"/create-room {roomNames[r]}");
                    });

                    // wait until server state shows all rooms exist (poll, not sleep)
                    var deadline = DateTime.UtcNow.AddSeconds(3);
                    while (DateTime.UtcNow < deadline)
                    {
                        bool allExist = true;
                        lock (roomsLock)
                        {
                            for (int r = 0; r < roomCount; r++)
                                if (!chatRooms.ContainsKey(roomNames[r].ToLower()))
                                { allExist = false; break; }
                        }
                        if (allExist) break;
                        Thread.Sleep(20);
                    }

                    // join all clients IN PARALLEL
                    Parallel.For(0, cfg.TotalClients, i =>
                    {
                        var c = clients[i];
                        if (c?.Connected != true) return;
                        int roomIdx = RoomIndexForClient(i, perRoom, remainder, roomCount);
                        c.Send($"/join-room {roomNames[roomIdx]}");
                    });

                    // wait until every room has its expected member count
                    deadline = DateTime.UtcNow.AddSeconds(5);
                    while (DateTime.UtcNow < deadline)
                    {
                        bool allInPlace = true;
                        lock (roomsLock)
                        {
                            for (int r = 0; r < roomCount; r++)
                            {
                                if (!chatRooms.TryGetValue(roomNames[r].ToLower(), out var room))
                                { allInPlace = false; break; }
                                int expected = perRoom + (r < remainder ? 1 : 0);
                                if (room.Clients.Count != expected) { allInPlace = false; break; }
                            }
                        }
                        if (allInPlace) break;
                        Thread.Sleep(20);
                    }

                    // re-snapshot: join broadcasts don't count, but this is defensive
                    beforeRecv = SnapshotRecv(clients);
                    beforeSent = SnapshotSent(clients);
                }

                // send messages IN PARALLEL
                int msgsPerPhase = cfg.MessagesPerPhase;
                Parallel.For(0, cfg.TotalClients, i =>
                {
                    var c = clients[i];
                    if (c?.Connected != true) return;
                    for (int m = 0; m < msgsPerPhase; m++)
                    {
                        c.SendChat($"p{phaseIdx} m{m} from {c.Name}");
                        if (msgsPerPhase > 1) Thread.Sleep(20); // tiny stagger to avoid a single TCP burst
                    }
                });

                // wait until receive count stops growing (poll, not sleep)
                WaitForSettle(clients, 400, 8000);

                phaseSw.Stop();
                int actualRecv = SnapshotRecv(clients) - beforeRecv;
                int actualSent = SnapshotSent(clients) - beforeSent;

                // theoretical expected receives (incl. self-echo): sum(room_size^2) * msgs
                long expectedRecv = 0;
                if (isGeneral)
                    expectedRecv = (long)cfg.TotalClients * cfg.TotalClients * msgsPerPhase;
                else
                    for (int r = 0; r < roomCount; r++)
                    {
                        long size = perRoom + (r < remainder ? 1 : 0);
                        expectedRecv += size * size * msgsPerPhase;
                    }

                string roomDesc = isGeneral ? "general" : $"{roomCount} rooms";
                sb.AppendLine($"[P{phaseIdx + 1}] {roomDesc} x {cfg.TotalClients}  sent={actualSent}  recv={actualRecv}  exp={expectedRecv}  t={phaseSw.Elapsed.TotalSeconds:F2}s");
            }

            // ---------- summary ----------
            sw.Stop();
            int totalErr = 0, minR = int.MaxValue, maxR = 0;
            foreach (var c in clients)
            {
                if (c == null) continue;
                totalErr += c.Errors;
                int r = Volatile.Read(ref c.ReceivedCount);
                if (r < minR) minR = r;
                if (r > maxR) maxR = r;
            }
            if (minR == int.MaxValue) minR = 0;

            sb.AppendLine("---");
            sb.AppendLine($"duration={sw.Elapsed.TotalSeconds:F2}s  connected={connected}/{cfg.TotalClients}  errors={totalErr}");
            sb.AppendLine($"per_client_recv  min={minR}  max={maxR}  avg={(connected > 0 ? (double)SnapshotRecv(clients) / connected : 0):F1}");
            sb.AppendLine("=== END SYNTH TEST ===");
        }
        catch (Exception ex)
        {
            sb.AppendLine($"FATAL: {ex.Message}");
        }
        finally
        {
            foreach (var c in clients) c?.Close();
            sb.AppendLine("clients closed.");
        }

        try { SendResponse(adminStream, sb.ToString()); }
        catch { Console.WriteLine("[synth] report delivery failed"); }
    }

    static int RoomStartIndex(int roomIdx, int perRoom, int remainder)
    {
        int offset = 0;
        for (int i = 0; i < roomIdx; i++) offset += perRoom + (i < remainder ? 1 : 0);
        return offset;
    }

    static int RoomIndexForClient(int clientIdx, int perRoom, int remainder, int roomCount)
    {
        int offset = 0;
        for (int r = 0; r < roomCount; r++)
        {
            int sz = perRoom + (r < remainder ? 1 : 0);
            if (clientIdx < offset + sz) return r;
            offset += sz;
        }
        return roomCount - 1;
    }

    static void WaitForSettle(SyntheticClient[] clients, int stableMs, int maxMs)
    {
        int lastSum = SnapshotRecv(clients);
        var lastChange = DateTime.UtcNow;
        var start = DateTime.UtcNow;
        while ((DateTime.UtcNow - start).TotalMilliseconds < maxMs)
        {
            Thread.Sleep(50);
            int curSum = SnapshotRecv(clients);
            if (curSum != lastSum) { lastSum = curSum; lastChange = DateTime.UtcNow; }
            else if ((DateTime.UtcNow - lastChange).TotalMilliseconds >= stableMs) return;
        }
    }

    static int SnapshotRecv(SyntheticClient[] arr)
    {
        int sum = 0;
        foreach (var c in arr) if (c != null) sum += Volatile.Read(ref c.ReceivedCount);
        return sum;
    }

    static int SnapshotSent(SyntheticClient[] arr)
    {
        int sum = 0;
        foreach (var c in arr) if (c != null) sum += Volatile.Read(ref c.SentChatCount);
        return sum;
    }

    static void Main(string[] args)
    {
        // Setup database connection
        SetupDatabaseConfiguration();

        // Initialize database and create tables if they don't exist
        InitializeDatabase();

        // Initialize the general chat room
        lock (roomsLock)
        {
            chatRooms["general"] = new ChatRoom("general");
            Console.WriteLine("Default 'general' room created");
        }

        // Load or create certificate
        X509Certificate2 serverCertificate = GetServerCertificate();

        int port = int.TryParse(Environment.GetEnvironmentVariable("TCP_PORT"), out int envPort) ? envPort : 8443;
        TcpListener server = new TcpListener(IPAddress.Any, port);
        server.Start();
        Console.WriteLine($"Secure server started on port {port}\nWaiting for connections...");

        while (true)
        {
            TcpClient client = server.AcceptTcpClient();
            Console.WriteLine($"New connection from {(client.Client.RemoteEndPoint?.ToString() ?? "unknown")}");

            Thread clientThread = new Thread(new ParameterizedThreadStart(HandleSecureClient));
            clientThread.Start(new SecureClientState { Client = client, Certificate = serverCertificate });
        }
    }

    // Method to set up the database configuration
    static void SetupDatabaseConfiguration()
    {
        DbConfig config;

        // Check if config file exists
        if (File.Exists(configPath))
        {
            try
            {
                // Load existing configuration
                string jsonContent = File.ReadAllText(configPath);
                config = JsonSerializer.Deserialize<DbConfig>(jsonContent) ?? new DbConfig();
                Console.WriteLine("Database configuration loaded from file.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error loading configuration file: {ex.Message}");
                config = GetConfigFromUser();
                SaveConfigToFile(config);
            }
        }
        else
        {
            // Configuration file doesn't exist, get from user
            Console.WriteLine("No database configuration found. Please provide MariaDB connection details:");
            config = GetConfigFromUser();
            SaveConfigToFile(config);
        }

        // Build connection string
        connectionString = $"Server={config.Server};Port={config.Port};Database={config.Database};User ID={config.Username};Password={config.Password};";

        // Test connection
        if (TestDatabaseConnection())
        {
            Console.WriteLine("Database connection successful!");
        }
        else
        {
            Console.WriteLine("Failed to connect to the database. Please check your configuration.");
            Console.WriteLine("Would you like to reconfigure? (y/n)");
            string response = Console.ReadLine()?.ToLower() ?? "";
            if (response == "y")
            {
                // Let user reconfigure without deleting file first
                config = GetConfigFromUser();
                SaveConfigToFile(config);
                // Test the new configuration
                connectionString = $"Server={config.Server};Port={config.Port};Database={config.Database};User ID={config.Username};Password={config.Password};";
                if (!TestDatabaseConnection())
                {
                    Console.WriteLine("Still unable to connect. Please check your MariaDB server.");
                    Environment.Exit(1); // Exit application
                }
            }
            else
            {
                Console.WriteLine("Cannot continue without database connection. Exiting.");
                Environment.Exit(1);
            }
        }
    }

    // Method to get configuration details from user
    static DbConfig GetConfigFromUser()
    {
        DbConfig config = new DbConfig();

        Console.Write("Server address (default: localhost): ");
        string server = Console.ReadLine() ?? "";
        config.Server = string.IsNullOrWhiteSpace(server) ? "localhost" : server;

        Console.Write("Port (default: 3306): ");
        string portStr = Console.ReadLine() ?? "";
        if (!int.TryParse(portStr, out int port) && !string.IsNullOrWhiteSpace(portStr))
        {
            port = 3306;
        }
        config.Port = string.IsNullOrWhiteSpace(portStr) ? 3306 : port;

        Console.Write("Database name: ");
        config.Database = Console.ReadLine() ?? "";
        while (string.IsNullOrWhiteSpace(config.Database))
        {
            Console.Write("Database name cannot be empty. Please enter a database name: ");
            config.Database = Console.ReadLine() ?? "";
        }

        Console.Write("Username: ");
        config.Username = Console.ReadLine() ?? "";
        while (string.IsNullOrWhiteSpace(config.Username))
        {
            Console.Write("Username cannot be empty. Please enter a username: ");
            config.Username = Console.ReadLine() ?? "";
        }

        Console.Write("Password: ");
        config.Password = GetPasswordFromConsole();

        return config;
    }

    // Method to get password without displaying it
    static string GetPasswordFromConsole()
    {
        string password = "";
        ConsoleKeyInfo key;

        do
        {
            key = Console.ReadKey(true);

            // Ignore any control key like Ctrl or Alt
            if (!char.IsControl(key.KeyChar))
            {
                password += key.KeyChar;
                Console.Write("*");
            }
            // Handle backspace
            else if (key.Key == ConsoleKey.Backspace && password.Length > 0)
            {
                password = password.Substring(0, password.Length - 1);
                Console.Write("\b \b");
            }
        } while (key.Key != ConsoleKey.Enter);

        Console.WriteLine();
        return password;
    }

    // Save configuration to file
    static void SaveConfigToFile(DbConfig config)
    {
        try
        {
            var options = new JsonSerializerOptions { WriteIndented = true };
            string jsonString = JsonSerializer.Serialize(config, options);
            File.WriteAllText(configPath, jsonString);
            Console.WriteLine($"Configuration saved to {configPath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error saving configuration: {ex.Message}");
        }
    }

    // Test the database connection
    static bool TestDatabaseConnection()
    {
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();
                return true;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Connection test failed: {ex.Message}");
            return false;
        }
    }

    // Add this method to create the database table
    static void InitializeDatabase()
    {
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();

                // Create users table if it doesn't exist
                string createTableSql = @"
                    CREATE TABLE IF NOT EXISTS users (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        username VARCHAR(50) NOT NULL UNIQUE,
                        password_hash VARCHAR(64) NOT NULL,
                        salt VARCHAR(64) NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )";

                using (var command = new MySqlCommand(createTableSql, connection))
                {
                    command.ExecuteNonQuery();
                }

                // Check if admin user exists, if not create it
                string checkAdminSql = "SELECT COUNT(*) FROM users WHERE username = 'admin'";
                using (var command = new MySqlCommand(checkAdminSql, connection))
                {
                    long adminCount = Convert.ToInt64(command.ExecuteScalar());
                    if (adminCount == 0)
                    {
                        // Create default admin user
                        string salt = GenerateSalt();
                        string passwordHash = HashPassword("senha123", salt);

                        string insertAdminSql = @"
                            INSERT INTO users (username, password_hash, salt)
                            VALUES (@username, @passwordHash, @salt)";

                        using (var insertCommand = new MySqlCommand(insertAdminSql, connection))
                        {
                            insertCommand.Parameters.AddWithValue("@username", "admin");
                            insertCommand.Parameters.AddWithValue("@passwordHash", passwordHash);
                            insertCommand.Parameters.AddWithValue("@salt", salt);
                            insertCommand.ExecuteNonQuery();
                        }

                        Console.WriteLine("Default admin user created");
                    }
                }

                Console.WriteLine("Database initialization completed");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database initialization error: {ex.Message}");
        }
    }

    // Generate a random salt for each user
    static string GenerateSalt()
    {
        byte[] saltBytes = new byte[32];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(saltBytes);
        }
        return Convert.ToBase64String(saltBytes);
    }

    // Update the password hashing to include salt
    static string HashPassword(string password, string salt)
    {
        using (SHA256 sha256 = SHA256.Create())
        {
            byte[] bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(password + salt));
            return BitConverter.ToString(bytes).Replace("-", "").ToLower();
        }
    }

    // Replace ValidateUser with database version
    static bool ValidateUserFromDatabase(string username, string password)
    {
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();
                string sql = "SELECT password_hash, salt FROM users WHERE username = @username";

                using (var command = new MySqlCommand(sql, connection))
                {
                    command.Parameters.AddWithValue("@username", username);

                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            string storedHash = reader.GetString("password_hash");
                            string salt = reader.GetString("salt");
                            string computedHash = HashPassword(password, salt);

                            return storedHash == computedHash;
                        }
                    }
                }
            }
            return false;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database error in ValidateUserFromDatabase: {ex.Message}");
            return false;
        }
    }

    // Replace RegisterUser with database version
    static bool RegisterUserToDatabase(string username, string password)
    {
        if (username.Equals("server", StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            using (var connection = new MySqlConnection(connectionString))
            {
                connection.Open();

                // Check if username already exists
                string checkSql = "SELECT COUNT(*) FROM users WHERE username = @username";
                using (var checkCommand = new MySqlCommand(checkSql, connection))
                {
                    checkCommand.Parameters.AddWithValue("@username", username);
                    long userCount = Convert.ToInt64(checkCommand.ExecuteScalar());
                    if (userCount > 0)
                    {
                        return false;
                    }
                }

                // Username doesn't exist, create new user
                string salt = GenerateSalt();
                string passwordHash = HashPassword(password, salt);

                string insertSql = @"
                    INSERT INTO users (username, password_hash, salt)
                    VALUES (@username, @passwordHash, @salt)";

                using (var command = new MySqlCommand(insertSql, connection))
                {
                    command.Parameters.AddWithValue("@username", username);
                    command.Parameters.AddWithValue("@passwordHash", passwordHash);
                    command.Parameters.AddWithValue("@salt", salt);

                    int rowsAffected = command.ExecuteNonQuery();
                    return rowsAffected > 0;
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Database error in RegisterUserToDatabase: {ex.Message}");
            return false;
        }
    }

    // Send help message based on user role
    static void SendHelpMessage(SslStream stream, bool isAdmin)
    {
        StringBuilder help = new StringBuilder();
        help.AppendLine("Available commands:");
        help.AppendLine("/help - Show this help message");
        help.AppendLine("/logout or /quit - Disconnect from the server");
        help.AppendLine("/create-room [roomName] - Create a new chat room");
        help.AppendLine("/join-room [roomName] - Switch to an existing chat room (leaves the current one)");
        help.AppendLine("/join [roomName] - Join a room and stay in your other rooms");
        help.AppendLine("/leave [roomName] - Leave one room (you keep the others)");
        help.AppendLine("/list-rooms - List all available chat rooms");
        help.AppendLine("/dm [username] [message] - Send a direct message to a user");
        help.AppendLine("/users - List users in your current room");

        if (isAdmin)
        {
            help.AppendLine("\nAdmin commands:");
            help.AppendLine("/kick [username] - Kick a user from the server");
            help.AppendLine("/delete-room [roomName] - Delete a chat room");
            help.AppendLine("/broadcast [message] - Broadcast message to all users");
            help.AppendLine("/server-status - Show server statistics");
            help.AppendLine("/ban [username] [minutes] - Ban a user for a specified number of minutes");
            help.AppendLine("/synth-test [clients] [rooms_csv] [msgs] - Synthetic load test");
            help.AppendLine("  e.g. /synth-test 128 1,2,4,8 5 - 128 clients, 4 phases, 5 msgs each");
        }

        SendResponse(stream, help.ToString());
    }

    // Create a new chat room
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

    // Join an existing chat room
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

    // Multi-room: join WITHOUT leaving the rooms you are already in. The new room becomes the active one.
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

    // List all available chat rooms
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

    // Send a direct message to another user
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

    // List users in the current room or all users if admin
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

    // Admin command to kick a user
    static void KickUser(string username, SslStream stream)
    {
        ClientInfo? targetClient = null;

        // Find the user across all rooms
        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                targetClient = room.Clients.FirstOrDefault(c =>
                    c.Username.Equals(username, StringComparison.OrdinalIgnoreCase));
                if (targetClient != null) break;
            }
        }

        if (targetClient == null)
        {
            SendResponse(stream, $"User '{username}' not found.");
            return;
        }

        if (username.Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            SendResponse(stream, "Cannot kick the admin user.");
            return;
        }

        try
        {
            // Notify the user they are being kicked
            SendResponse(targetClient.Stream, "You have been kicked from the server by an administrator.");

            // Force disconnect by closing the client
            targetClient.Client.Close();

            SendResponse(stream, $"User '{username}' has been kicked.");
            Console.WriteLine($"User '{username}' has been kicked by admin.");
        }
        catch (Exception ex)
        {
            SendResponse(stream, $"Error kicking user: {ex.Message}");
        }
    }

    // Admin command to delete a room
    static void DeleteRoom(string roomName, SslStream stream)
    {
        if (roomName.Equals("general", StringComparison.OrdinalIgnoreCase))
        {
            SendResponse(stream, "Cannot delete the 'general' room.");
            return;
        }

        lock (roomsLock)
        {
            if (!chatRooms.TryGetValue(roomName.ToLower(), out ChatRoom? room))
            {
                SendResponse(stream, $"Room '{roomName}' does not exist.");
                return;
            }

            // Move all users to general room
            ChatRoom generalRoom = chatRooms["general"];
            foreach (var client in room.Clients.ToList())
            {
                // Notify user
                SendResponse(client.Stream, $"Room '{roomName}' has been deleted by an administrator. You've been moved to 'general'.");

                // Move client
                room.RemoveClient(client);
                generalRoom.AddClient(client);
                if (client.CurrentRoom == room) client.CurrentRoom = generalRoom;
                SendJson(client.Stream, new Evt { T = "left", Room = room.Name });
                SendJson(client.Stream, new Evt { T = "joined", Room = generalRoom.Name });
            }

            // Remove room
            chatRooms.Remove(roomName.ToLower());
            SendResponse(stream, $"Room '{roomName}' deleted successfully and all users moved to 'general'.");
            Console.WriteLine($"Room '{roomName}' deleted by admin");
        }
    }

    // Admin command to broadcast to all users
    static void BroadcastGlobal(string message, SslStream stream)
    {
        lock (roomsLock)
        {
            foreach (var room in chatRooms.Values)
            {
                foreach (var client in room.Clients.ToList())
                {
                    try
                    {
                        TCPServer.SendResponse(client.Stream, $"[ADMIN BROADCAST]: {message}");
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Error broadcasting to {client.Username}: {ex.Message}");
                    }
                }
            }
        }

        SendResponse(stream, $"Broadcast sent: {message}");
        Console.WriteLine($"Admin broadcast: {message}");
    }

    // Admin command to get server status
    static void SendServerStatus(SslStream stream)
    {
        int totalUsers = 0;
        StringBuilder status = new StringBuilder();
        status.AppendLine("==== SERVER STATUS ====");

        lock (roomsLock)
        {
            status.AppendLine($"Total rooms: {chatRooms.Count}");

            foreach (var room in chatRooms)
            {
                totalUsers += room.Value.Clients.Count;
            }

            status.AppendLine($"Total connected users: {totalUsers}");
            status.AppendLine("\nRoom details:");

            foreach (var room in chatRooms)
            {
                status.AppendLine($"- {room.Key}: {room.Value.Clients.Count} users");
            }
        }

        status.AppendLine("\nServer uptime: " + (DateTime.Now - Process.GetCurrentProcess().StartTime).ToString(@"dd\.hh\:mm\:ss"));
        status.AppendLine("Memory usage: " + (Process.GetCurrentProcess().WorkingSet64 / (1024 * 1024)) + " MB");

        SendResponse(stream, status.ToString());
    }

    // Add this method
    static void LogMessage(string username, string roomName, string message)
    {
        try
        {
            string logEntry = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} | {username} | {roomName} | {message}";
            File.AppendAllText("chat_log.txt", logEntry + Environment.NewLine);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error logging message: {ex.Message}");
        }
    }

    // Implement the BanUser method
    static void BanUser(string username, int minutes, SslStream stream)
    {
        if (username.Equals("admin", StringComparison.OrdinalIgnoreCase))
        {
            SendResponse(stream, "Cannot ban the admin user.");
            return;
        }

        // Add to banned users list
        lock (bannedUsers)
        {
            bannedUsers[username.ToLower()] = DateTime.Now.AddMinutes(minutes);
        }

        // Kick the user if they're online
        KickUser(username, stream);

        SendResponse(stream, $"User '{username}' has been banned for {minutes} minutes.");
        Console.WriteLine($"User '{username}' has been banned for {minutes} minutes by admin.");
    }

    // Method to get or create a server certificate
    static X509Certificate2 GetServerCertificate()
    {
        const string certificatePath = "server_certificate.pfx";
        string certificatePassword = Environment.GetEnvironmentVariable("CERT_PASSWORD") ?? "securepassword";

        if (File.Exists(certificatePath))
        {
            try
            {
                return X509CertificateLoader.LoadPkcs12FromFile(certificatePath, certificatePassword);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error loading existing certificate: {ex.Message}");
                // Fall through to create a new one
            }
        }

        Console.WriteLine("Creating new self-signed certificate...");

        using (var rsa = RSA.Create(2048))
        {
            var request = new CertificateRequest(
                "CN=ChatServer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            var certificate = request.CreateSelfSigned(
                DateTimeOffset.Now,
                DateTimeOffset.Now.AddYears(1));

            File.WriteAllBytes(certificatePath,
                certificate.Export(X509ContentType.Pfx, certificatePassword));

            Console.WriteLine($"New self-signed certificate created at {certificatePath}");
            return certificate;
        }
    }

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

    // Helper method to send response to client
    // SslStream allows ONE write at a time, but other users' threads broadcast to this
    // stream while its own thread answers commands. Serialize every write per stream.
    // Messages end with '\n' so clients can split them even if TCP merges several.
    internal static void SendResponse(SslStream stream, string message)
    {
        byte[] responseBytes = Encoding.UTF8.GetBytes(message + "\n");
        lock (stream)
        {
            stream.Write(responseBytes, 0, responseBytes.Length);
        }
    }

    static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    internal static void SendJson(SslStream stream, object obj)
    {
        SendResponse(stream, JsonSerializer.Serialize(obj, JsonOpts));
    }

    // New clients send JSON; translate it to the text commands the rest of the server
    // already understands. Not JSON -> returned unchanged (old clients). Unknown "t" -> "" (ignored).
    static string TranslateJson(string line, out string? room)
    {
        room = null;
        if (line.Length == 0 || line[0] != '{') return line;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return line;
            string Get(string key) =>
                root.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

            switch (Get("t"))
            {
                case "login":    return $"/login {Get("user")}:{Get("pass")}";
                case "register": return $"/register {Get("user")}:{Get("pass")}";
                case "msg":
                    string rm = Get("room");
                    if (rm.Length > 0) room = rm;      // chat goes to this room (must be a member)
                    return Get("body");
                case "join":     return $"/join {Get("room")}";    // additive: keeps your other rooms
                case "leave":    return $"/leave {Get("room")}";
                case "dm":       return $"/dm {Get("to")} {Get("body")}";
                default:         return "";
            }
        }
        catch (JsonException) { return line; }
    }

    static bool PassesRateLimit(ClientInfo ci, ChatRoom room, SslStream stream)
    {
        // only while an admin /synth-test is running
        if (synthTestRunning && ci.Username.StartsWith("synth_")) return true;

        var now = DateTime.UtcNow;

        // 1. per client, all rooms
        if ((now - ci.LastMessageTime).TotalSeconds > 60) { ci.LastMessageTime = now; ci.MessageCount = 0; }
        if (++ci.MessageCount > LIMIT_CLIENT)
        { SendResponse(stream, "Rate limit: slow_down_global"); return false; }

        // 2. per client, per room
        ci.RoomRate.TryGetValue(room.Name, out var rr);
        if ((now - rr.start).TotalSeconds > 60) rr = (now, 0);
        rr.count++;
        ci.RoomRate[room.Name] = rr;
        if (rr.count > LIMIT_CLIENT_ROOM)
        { SendResponse(stream, $"Rate limit: slow_down_room {room.Name}"); return false; }

        // 3. per room, all clients
        if (!room.TryRoomRateLimit(LIMIT_ROOM))
        { SendResponse(stream, $"Rate limit: room_busy {room.Name}"); return false; }

        return true;
    }

}

// Splits the incoming TLS stream into messages.
// New clients end each message with '\n'. Old clients send no newline: a read that
// contains no '\n' at all (and nothing pending) is then treated as one message.
class MessageReader
{
    private const int MaxPending = 8192;
    private readonly SslStream stream;
    private readonly byte[] buf = new byte[4096];
    private readonly Decoder decoder = Encoding.UTF8.GetDecoder();
    private readonly Queue<string> ready = new Queue<string>();
    private string pending = "";

    public MessageReader(SslStream stream) { this.stream = stream; }

    // Returns null when the client disconnected.
    public string? Next()
    {
        while (ready.Count == 0)
        {
            int n = stream.Read(buf, 0, buf.Length);
            if (n == 0) return null;

            char[] chars = new char[Encoding.UTF8.GetMaxCharCount(n)];
            int c = decoder.GetChars(buf, 0, n, chars, 0);
            string text = pending + new string(chars, 0, c);

            if (text.Contains('\n'))
            {
                string[] parts = text.Split('\n');
                for (int i = 0; i < parts.Length - 1; i++) Enqueue(parts[i]);
                pending = parts[^1];
            }
            else if (pending.Length == 0 || text.Length > MaxPending)
            {
                Enqueue(text);       // legacy client (or runaway line): flush as one message
                pending = "";
            }
            else
            {
                pending = text;      // continuation of a partial newline-terminated line
            }
        }
        return ready.Dequeue();
    }

    private void Enqueue(string line)
    {
        line = line.Replace("\r", "");
        if (line.Length > 0) ready.Enqueue(line);
    }
}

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

class SynthConfig
{
    public int TotalClients { get; set; } = 64;
    public int[] PhaseRoomCounts { get; set; } = new[] { 1, 2, 4 };
    public int MessagesPerPhase { get; set; } = 1;
}

// Class to store database configuration
class DbConfig
{
    public string Server { get; set; } = "localhost";
    public int Port { get; set; } = 3306;
    public string Database { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
}

// Add this class after the DbConfig class
class ChatRoom
{
    public string Name { get; private set; }
    private readonly List<ClientInfo> clients = new List<ClientInfo>();
    private readonly object sync = new object();
    // Snapshot copy: safe to enumerate while other threads join/leave.
    public List<ClientInfo> Clients { get { lock (sync) { return clients.ToList(); } } }
    private DateTime roomWindowStart = DateTime.MinValue;
    private int roomCount = 0;

    public ChatRoom(string name)
    {
        Name = name;
    }

    public void AddClient(ClientInfo client)
    {
        lock (sync)
        {
            if (!clients.Contains(client)) clients.Add(client);
        }
        lock (client.Rooms) client.Rooms.Add(Name.ToLower());
    }

    public void RemoveClient(ClientInfo client)
    {
        lock (sync) { clients.Remove(client); }
        lock (client.Rooms) client.Rooms.Remove(Name.ToLower());
    }

    public void BroadcastMessage(string sender, string message)
    {
        foreach (var client in Clients) // snapshot
        {
            try
            {
                if (client.Username != sender) // Don't send back to sender
                {
                    TCPServer.SendResponse(client.Stream, $"[{Name}] {sender}: {message}");

                    bool isSys = sender == "Server";
                    TCPServer.SendJson(client.Stream, new Evt
                    {
                        T = isSys ? "sys" : "msg",
                        Room = Name,
                        From = isSys ? null : sender,
                        Body = message
                    });

                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error broadcasting to {client.Username}: {ex.Message}");
                // The client will be removed in the HandleClient method's finally block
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

class ClientInfo
{
    public TcpClient Client { get; set; }
    public SslStream Stream { get; set; }  // Change from SslStream to SslStream
    public string Username { get; set; }
    public ChatRoom CurrentRoom { get; set; }
    public DateTime LastMessageTime { get; set; } = DateTime.MinValue;
    public int MessageCount { get; set; } = 0;
    public Dictionary<string, (DateTime start, int count)> RoomRate { get; } = new();
    public HashSet<string> Rooms { get; } = new();   // lowercase names of EVERY room this client is in
    public List<string> RoomNames() { lock (Rooms) { return Rooms.ToList(); } }

    public ClientInfo(TcpClient client, SslStream stream, string username, ChatRoom room)
    {
        Client = client;
        Stream = stream;
        Username = username;
        CurrentRoom = room;
    }
}

class Evt
{
    public string T { get; set; } = "";
    public string? Room { get; set; }
    public string? From { get; set; }
    public string? To { get; set; }
    public string? Body { get; set; }
}

class SecureClientState
{
    public TcpClient Client { get; set; } = null!;
    public X509Certificate2 Certificate { get; set; } = null!;
}
